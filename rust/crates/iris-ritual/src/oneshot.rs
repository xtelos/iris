//! The one-shot ritual driver, as far as the answers that return BEFORE a page is judged (`cli.cmd_shoot` and `cli._run_browser` up to the
//! point the page is read): the target and scheme policy, the host allowlist, the window, the browser that is or is not there, a preflight
//! that fails, a contained cold launch, a navigation that produces no document, and a browser that never answers.
//!
//! THE ORDER IS THE FROZEN PYTHON'S, and it is a security property: nothing is spawned, dialled or created before the cheaper refusals have
//! had their say, so a refusal costs nothing and leaves nothing behind.
//!
//! 1. the remote host (a sandbox is the profiles row's: refused by name, never dialled through the plain path);
//! 2. the target policy (`file:`, `chrome:`, `view-source:` unless the caller said so, `javascript:` never);
//!    (and a host with `*` in it, C-32, is refused the same way: the resolver rule would be `EXCLUDE *`, which turns the blackhole off);
//! 3. the per-call allowlist (`--allow-host`: a list that would widen to everything is `refused:allow-host`);
//! 4. the window (`--window`: a size iris cannot read is `refused:window`, never a capture at another size);
//! 5. the browser (`refused:no-browser`; discovery is decided by the table, never after a failure: I-2);
//! 6. the preflight (`unreachable`, or `fail:status` for a server that answered 5xx), asked twice as `_verify` asks it;
//! 7. the launch: the armed test clock refuses first (C-30), then a contained `iris-*` profile directory, a slot of the box-wide pool
//!    (`refused:busy`, `refused:slots-unavailable`), the browser on the PIPE (no debugging port, T-01), the attach, downloads denied, and
//!    Page.navigate bounded at 30 s (T-02, T-03);
//! 8. the answers a navigation can give before the page is read: `unverified:no-document`, or a named non-pass for a browser that dies or
//!    goes quiet inside its deadline.
//!
//! A page that IS reached is read and judged by `verify` (settle, console, network, the checks, the frames, the dialogs, the canvas, the hover
//! visit, the bounce: P8-28 to P8-30); [`Outcome::Reached`] is what a caller that asks for no judgement gets. Every one-shot is a COLD browser: a new process, a new profile directory, torn down before this returns.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use iris_browser::discover::{self, Discovery, Mode};
use iris_browser::pin::Target;
use iris_cdp::{Browser, CdpError, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_proc::slots::{self, NoSlot};
use iris_script::flow::FlowRoots;
use iris_script::sandboxes::Sandbox;
use iris_script::signin as script_signin;
use iris_session::hostlist;
use iris_session::localprofiles;
use iris_session::policy;
use iris_state::dirs::{self, Env, Platform};
use iris_state::testclock;
use iris_verdict::text;
use iris_verdict::{pystr, Value};

use crate::act::hooks::RealHooks;
use crate::act::real::{ActState, RealDrive};
use crate::act::Raise;
use crate::netwatch::{self, Network};
use crate::plan::{self, Served};
use crate::preflight::{self, Preflight};
use crate::sandbox;
use crate::sandbox_pin::Check;
use crate::reads::PageReads;
use crate::presence;
use crate::{canvas, emulation, filmstrip, keyboard, recurrence, visual};
use crate::ready;
use crate::result::{self, Navigation, Unverified};
use crate::settle::{self, RealClock, Watched};
use crate::{after, console, consts, dialogs, flow, graduation, signin, verify};

/// `Browser.navigate`'s hard budget (`timeout=30.0`): the load, and the frame it names, and the world it reads from.
pub const NAVIGATE_BUDGET: Duration = Duration::from_secs(30);
/// The default `call` timeout of the attach (`timeout=15.0`).
pub const ATTACH_BUDGET: Duration = Duration::from_secs(15);

impl World<'_> {
    /// [`discover::recheck`] for this world: asked between a slot and a launch.
    ///
    /// # Errors
    /// The refusal's sentence.
    pub fn recheck(&self, exe: &Path) -> Result<(), String> {
        discover::recheck(self.discovery, self.chrome_override.as_deref(), self.env, self.target, exe)
    }
}

/// What the one-shot reads from outside itself, so a test gives it a private world.
pub struct World<'a> {
    pub env: &'a dyn Env,
    /// `IRIS_CHROME` as the raw bytes the process was given.
    pub chrome_override: Option<OsString>,
    pub platform: Platform,
    pub target: Target,
    /// Which browser discovery the table speaks for (`route::Table::browser_discovery`).
    pub discovery: Mode,
    /// `IRIS_ALLOW_SCHEMES`.
    pub scheme_env: Option<String>,
}

/// One `iris shoot URL` as far as this driver reads it.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub url: String,
    /// `prove` with neither a `--url` nor a `--repo` (P8-48c stage 4): the Python's `url` is `None`, which skips the target policy and is judged `unreachable` (`no host in url None`) after a browser
    /// is launched. `url` is then empty, and the front prints it as `null` and `None`.
    pub no_target: bool,
    /// `--allow-scheme`, each as given.
    pub allow_schemes: Vec<String>,
    /// `--allow-host`, each as given; `None` when the flag was never given (the Python holds `None`, not an empty list).
    pub allow_hosts: Option<Vec<String>>,
    pub allow_internal_hosts: bool,
    pub allow_all_hosts: bool,
    /// `--window`, as typed.
    pub window: Option<String>,
    /// `--dpr` (1 when not given).
    pub dpr: u32,
    /// `--dpr` as the int the parser held (1 when not given): `_device_of` refuses a device beside a ratio other than 1, whatever the launch could use.
    pub dpr_raw: Option<i64>,
    /// P8-33, `--device NAME` as typed: a closed table (`emulation::DEVICES`), applied after the browser attaches and BEFORE the first navigation, read back
    /// from the document; anything but `read_back: true` is `unverified:device` and nothing is captured. It sets the window and the launch ratio itself.
    pub device: Option<String>,
    /// P8-33, `--widths 390,768,1440` as typed: the whole ritual at each width, the WORST verdict reported with a per-width breakdown.
    pub widths: Option<String>,
    /// `--settle` (`None` when the flag was never given: the sampler is OPT-IN, and `None` is the old sleep-and-capture timing).
    pub settle: Option<f64>,
    /// `--ready-role`, `--ready-name`, `--ready-nth`, `--ready-text`, `--ready-timeout`, as given.
    pub ready: ready::Flags,
    /// `--bounce`: load, leave, load again three times, so a remount that kills a canvas or a mount is seen (`ritual.bounce`).
    pub bounce: bool,
    /// P8-29: judge the page the page-checks verify judges it (`None`: stop at [`Outcome::Reached`], as P8-27 and P8-28 do).
    pub judge: Option<Judge>,
    /// P8-31, `--film` with `--film-seconds`: film the page for this long AFTER the verdict is decided and report the contact sheet's reading under `film`.
    /// `None` is no film at all (an empty `--film ""` is none too, as the Python's truthiness makes it). `nan` and `inf` are legal here: they are clamped and
    /// said in `film.adjusted`, never filmed as asked.
    pub film_seconds: Option<f64>,
    /// P8-31, `--recurrence`: after a settle that held, film what is left of the settle budget and let a page that comes back to a picture it had already
    /// shown read `unverified:unsettled`. OFF means nothing is filmed and nothing is swept.
    pub recurrence: bool,
    /// P8-32, `--stay` (or a profile's `stay`): a document that ended on another PATH of the origin it was asked at reads `unverified:moved`. Off, the page it
    /// ended on is judged and the move is said in `reason` and in `moved`.
    pub stay: bool,
    /// P8-32, a verify's profile (`cmd_verify`): the exact request paths whose 404 is waived (`optional_requests`) and the app that is WIDE by design
    /// (`scrolls_horizontally`, which `fail:overflow` then does not speak about). Both are DECLARED, reviewed claims about an app, never a flag.
    pub optional_requests: Vec<String>,
    pub wide_by_design: bool,
    /// The profile the run NAMED (`verify myapp`): its origin is looked up before any other profile's, so `myapp.json` on a shipped profile's port uses its own
    /// `allow_hosts` and not the shipped profile's port-keyed exemption. A url-only run names none.
    pub named_profile: Option<String>,
    /// P8-36, `--keyboard` (`keyboard_walk=`): press Tab through the page AFTER the verdict and the film are decided and report the reading under `keyboard`
    /// (`keyboard.rs`). OFF adds no key at all.
    pub keyboard: bool,
    /// P8-39, a profile's sign-in (`login=prof.login`, `login_url=`): replayed on this browser BEFORE anything is judged (`signin.perform`), the route loaded again after it. A
    /// refusal or a failure does not stop the ritual (iris still captures, so a human can SEE why); it cannot come back a pass (`unverified:login`).
    pub login: Option<LoginAsk>,
    /// P8-39, `--after FLOW`: a recorded flow replayed to open a state between the load and the capture (`after.perform`). A flow that did not complete is `unverified:after`.
    pub after: Option<String>,
    /// Where a flow's name resolves (the config directory's `flows/`, then the checkout's): read by the sign-in and by `--after`, `None` when neither is asked.
    pub flow_roots: Option<FlowRoots>,
}

/// A profile's sign-in as a run is asked for it: the recorded flow's NAME and the credential KEY (never a value), and where the sign-in form is.
#[derive(Clone, Debug)]
pub struct LoginAsk {
    pub login: signin::Login,
    /// `profiles.url_for(prof, login.route)`: sign in WHERE THE FORM IS. A protected route does not have to show a login form to an anonymous visitor. `None`: the route itself.
    pub url: Option<String>,
}

/// What judging a reached page needs from outside the run: which opt-in checks may move a verdict, and where the planted pages, the graduation
/// ledger and the checkout are (a `fail:` whose planted file is gone is demoted, and an arm that has not graduated reports an advisory).
#[derive(Clone, Debug, Default)]
pub struct Judge {
    /// `--contrast`.
    pub contrast: bool,
    /// `--a11y`.
    pub a11y: bool,
    pub ledger: PathBuf,
    pub planted: PathBuf,
    pub root: PathBuf,
}

/// A browser that was started, for a test that asks whether it was cold and whether it is gone.
#[derive(Clone, Debug)]
pub struct Launched {
    pub pid: u32,
    pub profile_dir: PathBuf,
    pub slot: Option<usize>,
    pub exe: PathBuf,
    pub args: Vec<String>,
}

/// Observers, never inputs: nothing here can change an answer.
#[derive(Default)]
pub struct Hooks<'a> {
    pub launched: Option<&'a dyn Fn(&Launched)>,
    /// `on_capture`: called once with the raw PNG bytes iris JUDGED (the winning capture of the run), when there are any. The bytes are the AUDIT
    /// surface of `--out`, so they leave by a door of their own and never ride in the result (a verdict is JSON; raw bytes in it would be a wall of
    /// base64 helping nobody). Not called for an answer that comes before a page is judged: nothing was captured, and a placeholder would be
    /// iris fabricating evidence about what it saw.
    pub capture: Option<&'a dyn Fn(&[u8])>,
    /// `on_film`: called once with the contact sheet's PNG bytes when a film was taken and composed. The sheet is a picture DERIVED from a recording, never
    /// evidence (I-8), and it leaves by a door of its own so a `--repeat` can write the WINNING run's sheet and not the last run's.
    pub film: Option<&'a dyn Fn(&[u8])>,
}

/// The page was reached: the navigation committed a document and the top frame is known, and (P8-28) the run was WATCHED: the settle
/// sampler ran as `--settle` asked, and the console and the network were read from the mark armed before the navigation. What is judged from
/// that is `verify`'s: nothing here is a verdict.
#[derive(Clone, Debug, PartialEq)]
pub struct Reached {
    pub url: String,
    /// `wait_for_capture`: `settled` is tri-state, and a page that never changed paid its WHOLE budget (`watched`) and says why.
    pub watch: Watched,
    /// `console_errors`: what the page threw and logged as an error, each ending in its origin when the event named one.
    pub console: Vec<String>,
    /// `network`: the arm's reading over the run's events (default policy `target`).
    pub network: Network,
    /// The readiness wait's outcome when a condition was declared (`ready::Waited::value` plus `rewatched`).
    pub ready: Option<Value>,
}

/// What the driver came to.
#[derive(Clone, Debug)]
pub enum Outcome {
    /// A full-shaped result (exit 1: none of these is a pass).
    Result(Value),
    /// The page was reached and nothing before it said no.
    Reached(Reached),
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `cli.parse_window`: `(width, height)`, or the sentence the `ValueError` carries.
pub fn parse_window(text: &str) -> Result<(i64, i64), String> {
    let lowered = pystr::lower(text);
    let parts: Vec<&str> = lowered.split('x').collect();
    if parts.len() != 2 {
        return Err(format!("window must look like WIDTHxHEIGHT, got {}", pystr::str_repr(text)));
    }
    let (Some(w), Some(h)) = (py_int(parts[0]), py_int(parts[1])) else {
        return Err(format!("window must be two integers, got {}", pystr::str_repr(text)));
    };
    if w < 1 || h < 1 {
        return Err(format!("window dimensions must be positive, got {}", pystr::str_repr(text)));
    }
    Ok((w, h))
}

/// `int(text)` for a `str`, saturated at the `i64` bounds: a non-ASCII decimal digit reads as its digit, a non-ASCII space as a space, the
/// ASCII whitespace at both ends goes, one optional sign, digits with a single underscore between two digits, nothing else.
fn py_int(s: &str) -> Option<i64> {
    let mut mapped = String::with_capacity(s.len());
    for c in s.chars() {
        let cp = c as u32;
        if cp < 127 {
            mapped.push(c);
        } else if pystr::is_space(c) {
            mapped.push(' ');
        } else if let Some(v) = pystr::decimal_value(c) {
            mapped.push(char::from(b'0' + v as u8));
        } else {
            return None;
        }
    }
    let trimmed = mapped.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'));
    let (negative, body) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    if body.is_empty() {
        return None;
    }
    let (mut digits, mut prev_digit, mut value): (usize, bool, i128) = (0, false, 0);
    for c in body.chars() {
        if c == '_' {
            if !prev_digit {
                return None;
            }
            prev_digit = false;
        } else if c.is_ascii_digit() {
            digits += 1;
            prev_digit = true;
            value = value.saturating_mul(10).saturating_add(i128::from(c as u8 - b'0'));
        } else {
            return None;
        }
    }
    if !prev_digit || digits > 4300 {
        return None;
    }
    let signed = if negative { -value } else { value };
    Some(signed.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
}

/// The payload `cli.sandbox_refusal` prints (`cli.main`, outside the run): a refused sandbox resolution is `unverified` with the state `refused:sandbox`, not the
/// full-shaped verdict of a run that looked: nothing was dialled and no profile was resolved, so there is no `profile_source` either.
#[must_use]
pub fn sandbox_refusal(message: &str) -> Value {
    Value::Dict(vec![("verdict".to_string(), s("unverified")), ("state".to_string(), s("refused:sandbox")), ("reason".to_string(), Value::Str(format!("sandbox profile refused: {message}")))])
}

/// `profiles.resolve_once(None, url)` for a `shoot`: the sandbox a URL on the remote host's name asks for, resolved ONCE from `sandboxes.json`, and pinned for the
/// run (`require_origin`: the URL must be EXACTLY that sandbox's origin). `None` for a URL that is not on the remote host or is the shipped origin; a remote-host URL no
/// valid entry claims is the refusal, never a dial of the real host.
fn pin_of_url(url: &str, env: &dyn Env, platform: Platform) -> Result<Option<Sandbox>, String> {
    let file = dirs::config_dir(platform, env).map(|c| iris_os::path::separated(&c, "sandboxes.json")).unwrap_or_default();
    let Some(sbx) = sandbox::for_url(url, None, &file).map_err(|e| e.0)? else { return Ok(None) };
    sandbox::require_origin(&sbx, url).map_err(|e| e.0)?;
    Ok(Some(sbx))
}

/// `browser._no_document_reason`.
#[must_use]
pub fn no_document_reason(url: &str, kind: &str, error_text: Option<&str>) -> String {
    let where_ = text::printable(&iris_verdict::userinfo::mask_url(url), Some(text::URL_LIMIT)).into_string();
    let why = text::printable(error_text.unwrap_or("None"), Some(80)).into_string();
    match kind {
        "download" => format!("Chrome turned the navigation to {where_} into a download ({why}), so no document was loaded: this URL is a file, not a page"),
        "cancelled" => format!(
            "the navigation to {where_} was cancelled before it began ({why}, and Chrome gave it no loader id): a beforeunload dialog that was dismissed does this, so the tab is still on the document it was already on and nothing was loaded"
        ),
        _ => format!(
            "Chrome loaded no document from {where_} ({why}) and it is not a download: a 204 No Content answers this way, and so does a URL scheme Chrome hands to another application, so there is no page to look at"
        ),
    }
}

/// A CDP failure as the frozen Python words it, where the words are a promise: `CDP timeout after 29.6s waiting for id=10`. The seconds are the time
/// the failing call was GIVEN (the Python prints the `timeout` of the call: what was left of the 30 s when it went out, 29.6 for a call 400 ms into
/// the load), which is what the call waited, and the id is this implementation's own request counter (the comparator masks the digits and holds the
/// rest exact).
#[must_use]
pub fn py_message(err: &CdpError) -> String {
    failure_text(err, Duration::ZERO)
}

/// [`py_message`] with the budget a "page did not reach readyState 'complete'" names.
#[must_use]
pub fn failure_text(err: &CdpError, budget: Duration) -> String {
    match err {
        CdpError::Timeout { what, waited, .. } => {
            let id = what.rsplit_once("(id=").and_then(|(_, rest)| rest.strip_suffix(')')).unwrap_or("?");
            format!("CDP timeout after {:.1}s waiting for id={id}", waited.as_secs_f64())
        }
        CdpError::NotReady { stalled, .. } => format!("page did not reach readyState 'complete' within {:.1}s{stalled}", budget.as_secs_f64()),
        CdpError::WorldUnavailable(why) => why.clone(),
        // `BrowserError`'s own words: the reader's "browser closed the pipe" stands alone, and an error object is printed as the dict the Python holds
        CdpError::Closed(why) if why.starts_with("browser closed the pipe") => why.clone(),
        CdpError::Remote { method, code, message } => format!("{method} failed: {{'code': {code}, 'message': {}}}", iris_script::pyrepr::str_repr(message)),
        other => other.to_string(),
    }
}

pub(crate) fn navigation_of(url: &str, err: &CdpError) -> Option<Navigation> {
    let CdpError::NoDocument { kind, detail } = err else { return None };
    let (kind, error_text) = match *kind {
        "cancelled" => ("cancelled", detail.strip_suffix(" with no loader id").unwrap_or(detail).to_string()),
        "download" => ("download", detail.clone()),
        _ => ("no-content", detail.clone()),
    };
    Some(Navigation { url: url.to_string(), kind, error_text: Some(error_text.clone()), is_download: kind == "download", reason: no_document_reason(url, kind, Some(&error_text)) })
}

/// `slots.busy_info` and `slots.busy_message`.
pub(crate) fn busy_value(slots_n: usize, waited: Duration, wait: f64, holders: &[slots::Holder]) -> (Value, String) {
    let age = |pid: u32| -> Value {
        let start = iris_proc::snapshot::read(pid).map(|s| s.starttime);
        let uptime = iris_os::snapshot::uptime_seconds();
        let hz = iris_os::sys::clock_ticks_per_second();
        match (start, uptime, hz) {
            (Some(st), Some(up), hz) if hz > 0 => Value::Int(((up - st as f64 / hz as f64) as i64).max(0)),
            _ => Value::Null,
        }
    };
    let waited_r = (waited.as_secs_f64() * 10.0).round() / 10.0;
    let rows: Vec<Value> = holders
        .iter()
        .map(|h| Value::Dict(vec![("slot".to_string(), Value::Int(h.slot as i64)), ("pid".to_string(), Value::Int(i64::from(h.pid))), ("age".to_string(), age(h.pid))]))
        .collect();
    let who: Vec<String> = rows
        .iter()
        .zip(holders)
        .map(|(row, h)| match row.get("age") {
            Some(Value::Int(a)) => format!("pid {} (up {a}s)", h.pid),
            _ => format!("pid {}", h.pid),
        })
        .collect();
    let message = format!(
        "refused:busy: iris already runs {slots_n} browser(s) at once on this box{}; waited {waited_r:.1}s for a free slot. A slot frees when its browser closes or its process dies; retry, or raise {}",
        if who.is_empty() { String::new() } else { format!(" (holders: {})", who.join(", ")) },
        slots::SLOTS_ENV
    );
    let info = Value::Dict(vec![
        ("slots".to_string(), Value::Int(slots_n as i64)),
        ("waited".to_string(), Value::Float(waited_r)),
        ("wait".to_string(), Value::Float(wait)),
        ("holders".to_string(), Value::List(rows)),
        ("unusable".to_string(), Value::Int(0)),
    ]);
    (info, message)
}

pub(crate) const SLOTS_FIX: &str = "Point IRIS_SESSIONS (or XDG_STATE_HOME) at a directory iris can write, fix the path named above, or set IRIS_BROWSER_SLOTS=off to run without the box-wide limit (concurrency is then unbounded)";

/// The slot pool reads its variables through this, so a test's private environment reaches it (the pool has its own `Env` trait).
pub(crate) struct SlotEnv<'a>(pub(crate) &'a dyn Env);

impl slots::Env for SlotEnv<'_> {
    fn get(&self, name: &str) -> Option<String> {
        self.0.get(name)
    }
}

/// Why the box-wide slot pool did not give a slot: `browser.SlotsRefused`'s `state` and `str(exc)` (`refused:busy`, `refused:slots-unavailable`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotRefusal {
    pub state: String,
    pub reason: String,
}

/// `Browser.start`'s slot: a slot of the box-wide pool, or `None` when the pool is switched off (`IRIS_BROWSER_SLOTS=off`). The one door a browser that is NOT one of the verbs of this
/// module takes (the scratch browser of `iris cut`, P8-47): its refusals are the Python's own sentences, so the answer is the same whichever caller asked.
///
/// # Errors
/// [`SlotRefusal`]: every slot held for the whole wait, or a pool that cannot be used (no state location, an untrusted directory).
pub fn acquire_slot(env: &dyn Env, platform: Platform) -> Result<Option<slots::Slot>, SlotRefusal> {
    if slots::disabled(&SlotEnv(env)) {
        return Ok(None);
    }
    let sessions = dirs::sessions_file(platform, env).map_err(|e| SlotRefusal {
        state: "refused:slots-unavailable".to_string(),
        reason: format!("refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: no state location ({e:?}). {SLOTS_FIX}"),
    })?;
    let dir = slots::slot_dir(Path::new(&sessions));
    let (k, _) = slots::slot_count(&SlotEnv(env), slots::default_slots());
    let (wait, _) = slots::slot_wait(&SlotEnv(env));
    match slots::acquire(&dir, k, Duration::from_secs_f64(wait)) {
        Ok(slot) => Ok(Some(slot)),
        Err(NoSlot::Busy { slots: n, waited, holders }) => Err(SlotRefusal { state: "refused:busy".to_string(), reason: busy_value(n, waited, wait, &holders).1 }),
        Err(NoSlot::Unavailable { reason, .. }) => {
            let cause = text::printable(&reason, None).into_string();
            Err(SlotRefusal {
                state: "refused:slots-unavailable".to_string(),
                reason: format!("refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: {cause}. {SLOTS_FIX}"),
            })
        }
    }
}

/// What a launch holds, dropped in the order that is the teardown: the browser first (its process group ends), then the slot (the `flock`
/// is released), then the profile directory (removed, contained: it is a directory this process made).
struct Live {
    browser: Browser,
    slot: Option<slots::Slot>,
    profile: ProfileDir,
}

/// What the refusals that come BEFORE any browser decided: the one browser, the parsed window and readiness condition, the validated host list. A
/// `--repeat` makes this once and runs the browser N times over it.
#[derive(Clone)]
pub struct Prepared {
    exe: PathBuf,
    window: Option<(i64, i64)>,
    /// The ratio the browser is LAUNCHED at: `--dpr`, or the device's nearest whole number.
    dpr: u32,
    /// The device the run was asked for (already validated against the table).
    device: Option<&'static emulation::Device>,
    /// `--widths`, parsed and de-duplicated in order: one cold run per width, the worst verdict wins.
    pub widths: Option<Vec<i64>>,
    blackhole: bool,
    call_hosts: Vec<String>,
    ready: Option<(ready::Spec, Option<f64>)>,
    /// The sandbox this run resolved (a `--url` on the remote host's name, or a `<remote>@<name>` repo): the one address the preflight dials, the one certificate it
    /// trusts and the one key the browser is told to accept.
    pin: Option<Sandbox>,
    /// Set for an app profile ([`prepare_app`]): the run launches that app instead of the browser at `exe`.
    app: Option<AppRun>,
}

/// Run one `iris shoot` as far as the answers that return before the page is judged.
pub fn shoot(req: &Request, world: &World<'_>, hooks: &Hooks<'_>) -> Outcome {
    match prepare(req, world) {
        Ok(prepared) => run_prepared(req, world, hooks, &prepared),
        Err(refusal) => Outcome::Result(refusal),
    }
}

/// The browser half of [`shoot`], over what [`prepare`] decided.
pub fn run_prepared(req: &Request, world: &World<'_>, hooks: &Hooks<'_>, prepared: &Prepared) -> Outcome {
    run_browser(req, world, hooks, prepared)
}

/// Every refusal that returns before a browser starts (steps 1 to 5, and the https answer), in the frozen Python's order, as `cmd_shoot` makes them before
/// `_repeat` is reached: the refusal is the result, once, and it is NEVER repeated and carries no `stability` (a run count and "every run is a cold start (new
/// browser, new profile dir)" would assert runs that never started a browser). `Err` is that finished result.
pub fn prepare(req: &Request, world: &World<'_>) -> Result<Prepared, Value> {
    let url = req.url.as_str();
    let blackhole = !req.allow_all_hosts;

    // 1. THE REMOTE HOST, resolved before the verb runs (`run_verb`): a URL on the shared remote host's name is a sandbox origin (pinned for the run) or a refusal,
    // because the plain path would resolve the real shared host, which no sandbox flow may contact.
    let pin = match pin_of_url(url, world.env, world.platform) {
        Ok(p) => p,
        Err(message) => return Err(sandbox_refusal(&message)),
    };

    // 2. THE TARGET POLICY comes first: a refused scheme costs nothing and leaves nothing behind.
    let allowed = policy::allowed_for(&req.allow_schemes, world.scheme_env.as_deref());
    if let Some(refusal) = policy::check_target(url, &allowed) {
        return Err(result::unverified(&Unverified::new(&refusal.url, &refusal.reason, blackhole)));
    }

    // 2b. A HOST WITH `*` IN IT (C-32) is refused as the target policy refuses a target, by `refused:scheme`, before anything is dialled or built;
    // every other host follows the Python's path.
    if let Some(why) = plan::unsafe_host(url, blackhole) {
        let reason = format!("{}: {why}. iris opens http and https urls by default", policy::STATE);
        return Err(result::unverified(&Unverified::new(&policy::redact(&iris_session::pyprint::encode_real(url), 200), &reason, blackhole)));
    }

    // 3. THE PER-CALL ALLOWLIST, validated before the window, the browser, the preflight or any process.
    let hosts_value = req.allow_hosts.as_ref().map_or(Value::Null, |h| Value::List(h.iter().map(|x| s(x)).collect()));
    let call_hosts = match hostlist::check(&hosts_value, req.allow_internal_hosts, Some(hostlist::MAX_ENTRIES)) {
        Ok(h) => h,
        Err(e) => return Err(result::unverified(&Unverified::new(url, &e.0, blackhole))),
    };

    // 3a. D-14: a pinned run refuses `--allow-all-hosts` and an allow-host wildcard that covers the remote host, before anything is dialled or built
    if let Some(why) = pin.as_ref().and_then(|sbx| crate::sandbox_pin::policy(sbx, blackhole, &call_hosts)) {
        return Err(sandbox_refusal(&why));
    }

    // 3b. THE READINESS CONDITION (P7-25), validated by the profile's own parser before a browser exists: a `--ready-*` iris cannot read is
    // refused, never run as "no condition".
    let ready = match ready::parse(&req.ready) {
        Ok(r) => r,
        Err(why) => {
            let reason = format!("invalid --ready-*: {why}");
            return Err(result::unverified(&Unverified { call_allow_hosts: &call_hosts, ..Unverified::new(url, &reason, blackhole) }));
        }
    };

    // 4. THE WINDOW, parsed before anything else, so a size iris cannot read does not become readable by starting a browser.
    let window = match req.window.as_deref().map(parse_window) {
        None => None,
        Some(Ok(w)) => Some(w),
        Some(Err(why)) => {
            let reason = format!("invalid --window: {why}");
            let mut bad = result::unverified(&Unverified { arm: Some("refused:window"), call_allow_hosts: &call_hosts, ..Unverified::new(url, &reason, blackhole) });
            result::set(&mut bad, "viewport", Value::Null);
            return Err(bad);
        }
    };

    // 4b. THE DEVICE (P6-28), beside the window and for its reason: a refusal before any browser, with `viewport` null because nothing was captured. A
    // device is a whole look (size, pixel ratio, user agent, touch), so it is refused, rather than merged, beside a flag that also sets the size.
    let mut window = window;
    let mut launch_dpr = req.dpr;
    let mut device = None;
    if let Some(name) = req.device.as_deref() {
        let refusal = match emulation::check_device(name) {
            Err(why) => Some(format!("invalid --device: {why}")),
            Ok(d) => {
                let mut clash = Vec::new();
                if req.window.is_some() {
                    clash.push("--window");
                }
                if req.widths.is_some() {
                    clash.push("--widths");
                }
                if req.dpr_raw.is_some_and(|n| n != 1) {
                    clash.push("--dpr");
                }
                if clash.is_empty() {
                    device = Some(d);
                    None
                } else {
                    Some(format!("invalid --device: {name} sets the size, the pixel ratio, the user agent and touch together, so it cannot be combined with {}", clash.join(", ")))
                }
            }
        };
        if let Some(reason) = refusal {
            let mut bad = result::unverified(&Unverified { arm: Some("refused:device"), call_allow_hosts: &call_hosts, ..Unverified::new(url, &reason, blackhole) });
            result::set(&mut bad, "viewport", Value::Null);
            return Err(bad);
        }
    }
    if let Some(d) = device {
        window = Some(emulation::device_window(d));
        launch_dpr = emulation::device_launch_dpr(d);
    }

    // 4c. THE WIDTHS, parsed here beside the window and for its reason: a width iris cannot parse does not become parseable by starting a browser, and
    // answering a request for three widths with one desktop capture and no error is the failure `--window` already shipped once.
    let widths = match req.widths.as_deref().map(parse_widths) {
        None => None,
        Some(Ok(w)) => Some(w),
        Some(Err(why)) => {
            let reason = format!("invalid --widths: {why}");
            return Err(result::unverified(&Unverified { window, call_allow_hosts: &call_hosts, ..Unverified::new(url, &reason, blackhole) }));
        }
    };

    // 5. THE BROWSER: decided before the call and never replaced after a failure (I-2).
    let disc = discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target);
    let exe = match disc {
        Discovery::Found { exec, .. } => PathBuf::from(exec),
        other => {
            let reason = match &other {
                Discovery::OverrideMissing { value } => format!("chrome-headless-shell not installed: {}={value}, and iris cannot see anything there", discover::IRIS_CHROME_ENV),
                Discovery::InstalledRefused { reason } => format!("chrome-headless-shell not installed: {reason}"),
                _ => "chrome-headless-shell not installed; run: iris browser install".to_string(),
            };
            return Err(result::unverified(&Unverified { window, call_allow_hosts: &call_hosts, arm: Some("refused:no-browser"), ..Unverified::new(url, &reason, blackhole) }));
        }
    };

    Ok(Prepared { exe, window, dpr: launch_dpr, device, widths, blackhole, call_hosts, ready, pin, app: None })
}

impl Prepared {
    /// The window the run was prepared at (`--window`, or the device's), `None` for the browser's own 1280 x 800.
    #[must_use]
    pub fn window(&self) -> Option<(i64, i64)> {
        self.window
    }

    /// The same prepared run at another window: one width of `--widths` (`once_at((w, height))`).
    #[must_use]
    pub fn at_window(&self, window: (i64, i64)) -> Prepared {
        Prepared { window: Some(window), ..self.clone() }
    }
}

/// The exact decimal text of an int `py_int` saturated: its sign and its digits (a non-ASCII decimal digit read as its digit, underscores dropped, leading zeros gone).
fn exact_digits(part: &str) -> String {
    let negative = part.trim_matches(pystr::is_space).starts_with('-');
    let digits: String = part.chars().filter_map(|c| if c.is_ascii_digit() { Some(c) } else { pystr::decimal_value(c).map(|v| char::from(b'0' + v as u8)) }).collect();
    let digits = digits.trim_start_matches('0');
    format!("{}{}", if negative { "-" } else { "" }, if digits.is_empty() { "0" } else { digits })
}

/// `cli.parse_widths`: `[int, ...]` from `390,768,1440`, de-duplicated in order, or the sentence the `ValueError` carries. Parsed BEFORE a browser starts.
///
/// # Errors
/// No number at all, a part that is not a whole number, or a width outside 1 to 10000.
pub fn parse_widths(text: &str) -> Result<Vec<i64>, String> {
    let parts: Vec<&str> = text.split(',').map(|p| p.trim_matches(pystr::is_space)).filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return Err(format!("widths must be one or more numbers, got {}", pystr::str_repr(text)));
    }
    let mut seen: Vec<i64> = Vec::new();
    for part in parts {
        let Some(w) = py_int(part) else { return Err(format!("widths must be whole numbers, got {}", pystr::str_repr(part))) };
        if !(1..=10_000).contains(&w) {
            // `%d` of a Python int, which is exact past the machine's range where `py_int` saturates
            let shown = if w == i64::MAX || w == i64::MIN { exact_digits(part) } else { w.to_string() };
            return Err(format!("width {shown} is not a viewport anybody uses"));
        }
        // DEDUPED IN ORDER, because running 1280 twice is a repeat wearing a different flag
        if !seen.contains(&w) {
            seen.push(w);
        }
    }
    Ok(seen)
}

/// Every refusal that returns before a browser starts, as `cmd_verify` makes them: the order is NOT `cmd_shoot`'s. The browser is asked for FIRST (a profile's route
/// is a url nobody typed, so there is nothing to refuse about it while iris has no browser to look with), then the target policy (a profile's scheme is its author's,
/// a caller-supplied scheme: a profile that declared `file` would otherwise be the way round the refusal), then the per-call allowlist, then the device and the widths (P8-48c),
/// all before a dev server is started or a browser is built. A verify has no `--window`, no `--ready-*` flags and no `--allow-scheme`: the readiness condition is the PROFILE's
/// (`ready`, decided by the caller from `Profile.ready_for(route)`), the viewport is the default unless a device or `--widths` sets it and the policy asks no scheme beyond the default web ones (not even `IRIS_ALLOW_SCHEMES`).
///
/// `pin` is the sandbox the repo named (`<remote>@<name>`), already resolved. `Err` is that finished result: once, never repeated, no `stability`.
pub fn prepare_verify(req: &Request, world: &World<'_>, pin: Option<Sandbox>, ready: Option<(ready::Spec, Option<f64>)>) -> Result<Prepared, Value> {
    let url = req.url.as_str();
    let disc = discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target);
    let exe = match disc {
        Discovery::Found { exec, .. } => PathBuf::from(exec),
        other => {
            let reason = match &other {
                Discovery::OverrideMissing { value } => format!("chrome-headless-shell not installed: {}={value}, and iris cannot see anything there", discover::IRIS_CHROME_ENV),
                Discovery::InstalledRefused { reason } => format!("chrome-headless-shell not installed: {reason}"),
                _ => "chrome-headless-shell not installed; run: iris browser install".to_string(),
            };
            return Err(result::unverified(&Unverified { arm: Some("refused:no-browser"), ..Unverified::new(url, &reason, true) }));
        }
    };
    // `policy.check_target(url)`: no caller-allowed scheme
    let allowed = policy::allowed_for(&[], None);
    if let Some(refusal) = policy::check_target(url, &allowed) {
        return Err(result::unverified(&Unverified::new(&refusal.url, &refusal.reason, true)));
    }
    let hosts_value = req.allow_hosts.as_ref().map_or(Value::Null, |h| Value::List(h.iter().map(|x| s(x)).collect()));
    let call_hosts = match hostlist::check(&hosts_value, req.allow_internal_hosts, Some(hostlist::MAX_ENTRIES)) {
        Ok(h) => h,
        Err(e) => return Err(result::unverified(&Unverified::new(url, &e.0, true))),
    };
    if let Some(why) = pin.as_ref().and_then(|sbx| crate::sandbox_pin::policy(sbx, true, &call_hosts)) {
        return Err(sandbox_refusal(&why));
    }
    // THE DEVICE (P6-28), and then THE WIDTHS, judged after the browser, the target policy and the allowlist (the order of `cmd_verify`, which asks for the browser before the device:
    // `shoot` judges both first), and BEFORE a dev server is started or a browser is built. A verify has no `--window`, so the only clashes are `--widths` and a `--dpr` other than 1.
    //
    // THE SHAPE OF THESE REFUSALS IS NOT A SHOOT'S: `ritual.unverified(url, reason, arm="refused:device")` with no window and no allowlist, so the answer keeps the default viewport
    // `[1280, 800]` (a shoot's says `viewport: null` for a device and the window for the widths) and the plain isolation of a run that named no host (a shoot's carries the call's own).
    let mut window = None;
    let mut launch_dpr = req.dpr;
    let mut device = None;
    if let Some(name) = req.device.as_deref() {
        let refusal = match emulation::check_device(name) {
            Err(why) => Some(format!("invalid --device: {why}")),
            Ok(d) => {
                let mut clash = Vec::new();
                if req.widths.is_some() {
                    clash.push("--widths");
                }
                if req.dpr_raw.is_some_and(|n| n != 1) {
                    clash.push("--dpr");
                }
                if clash.is_empty() {
                    device = Some(d);
                    None
                } else {
                    Some(format!("invalid --device: {name} sets the size, the pixel ratio, the user agent and touch together, so it cannot be combined with {}", clash.join(", ")))
                }
            }
        };
        if let Some(reason) = refusal {
            return Err(result::unverified(&Unverified { arm: Some("refused:device"), ..Unverified::new(url, &reason, true) }));
        }
    }
    if let Some(d) = device {
        window = Some(emulation::device_window(d));
        launch_dpr = emulation::device_launch_dpr(d);
    }
    let widths = match req.widths.as_deref().map(parse_widths) {
        None => None,
        Some(Ok(w)) => Some(w),
        Some(Err(why)) => return Err(result::unverified(&Unverified::new(url, &format!("invalid --widths: {why}"), true))),
    };
    Ok(Prepared { exe, window, dpr: launch_dpr, device, widths, blackhole: true, call_hosts, ready, pin, app: None })
}

/// A refusal of `cmd_prove` that comes BEFORE a browser: the state, the url it names and the sentence, in `prove.result`'s own shape (not a verdict's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveRefusal {
    pub state: String,
    pub url: String,
    pub reason: String,
}

/// Every refusal `cmd_prove` makes before it starts a browser, in its order: the target policy (`policy.check_target(url, _allowed_schemes(args))`, a profile's own url
/// included), the wildcard host (C-32: a Rust-only refusal, the same as `shoot`'s), the per-call allowlist, and a browser that is not there. `ready` is the profile's
/// readiness condition for the route, asked of the BASELINE alone. The browser is asked for LAST, as `cmd_prove` does (`verify` asks first), and its absence has one
/// sentence whatever the reason (`paths.chrome_shell()` says `None` and no more).
///
/// `req.allow_schemes` and `world.scheme_env` are the schemes the call may name beyond the web; `req.allow_hosts` and `req.allow_internal_hosts` the per-call allowlist.
///
/// `pin` is the sandbox the run names (`--repo <remote>@<name>`, or a `--url` on the remote host's name that `sandboxes.json` claims), already resolved by the front. D-14 (P8-48c stage 3): a run that pins
/// a sandbox is refused BEFORE a browser, a socket or a profile directory exists when its allow-list would widen what the pinned certificate vouches for (`sandbox_pin::policy`); the refusal is
/// [`ProveRefusal`]'s `refused:sandbox`, in the sentence `cli.sandbox_refusal` prints.
///
/// # Errors
/// [`ProveRefusal`].
pub fn prepare_prove(req: &Request, world: &World<'_>, pin: Option<Sandbox>, ready: Option<(ready::Spec, Option<f64>)>) -> Result<Prepared, ProveRefusal> {
    let url = req.url.as_str();
    let allowed = policy::allowed_for(&req.allow_schemes, world.scheme_env.as_deref());
    // `url is not None`: a run that names no target at all skips the target policy, as the frozen `cmd_prove` does
    if !req.no_target {
        if let Some(refusal) = policy::check_target(url, &allowed) {
            return Err(ProveRefusal { state: policy::STATE.to_string(), url: refusal.url, reason: refusal.reason });
        }
        if let Some(why) = plan::unsafe_host(url, true) {
            let reason = format!("{}: {why}. iris opens http and https urls by default", policy::STATE);
            return Err(ProveRefusal { state: policy::STATE.to_string(), url: policy::redact(&iris_session::pyprint::encode_real(url), 200), reason });
        }
    }
    let hosts_value = req.allow_hosts.as_ref().map_or(Value::Null, |h| Value::List(h.iter().map(|x| s(x)).collect()));
    let call_hosts = match hostlist::check(&hosts_value, req.allow_internal_hosts, Some(hostlist::MAX_ENTRIES)) {
        Ok(h) => h,
        Err(e) => return Err(ProveRefusal { state: hostlist::STATE.to_string(), url: url.to_string(), reason: e.0 }),
    };
    // D-14: an allow-host that would let the pin vouch for another host, or that covers the remote host, is refused before anything is dialled (a prove run has no `--allow-all-hosts`)
    if let Some(why) = pin.as_ref().and_then(|sbx| crate::sandbox_pin::policy(sbx, true, &call_hosts)) {
        // the BARE sentence: the front prints it as `cli.sandbox_refusal` does (outside the run, `sandbox profile refused: <why>`)
        return Err(ProveRefusal { state: "refused:sandbox".to_string(), url: url.to_string(), reason: why });
    }
    let exe = match discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target) {
        Discovery::Found { exec, .. } => PathBuf::from(exec),
        other => return Err(ProveRefusal { state: "unverified".to_string(), url: url.to_string(), reason: no_browser_sentence(&other) }),
    };
    Ok(Prepared { exe, window: None, dpr: req.dpr.max(1), device: None, widths: None, blackhole: true, call_hosts, ready, pin, app: None })
}

/// A refusal of `cmd_sweep` that comes BEFORE a browser: the state and the sentence, in `sweep.result`'s own shape. `with_states` says whether the refusal names the profile's
/// declared states (`states=[...]`): the missing browser does, the scheme, the allowlist and the device do not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepRefusal {
    pub state: String,
    pub reason: String,
    pub with_states: bool,
}

/// Every refusal `cmd_sweep` makes before it starts a dev server or a browser, in its order: the browser (`paths.chrome_shell()`, `unverified`, whatever the reason), the
/// target policy over the FIRST route's url (every route is built on the profile's one scheme, and no scheme beyond the web ones is allowed), the wildcard host (C-32: a
/// Rust-only refusal, the same as `shoot`'s), the per-call allowlist, and the device (`_device_of`: a name iris does not know, or a pixel ratio beside it).
///
/// `req.url` is the first route's url. `device` is the `--device` name as typed. `pin` is the sandbox a `<remote>@<name>` repo names, already resolved by the front: D-14 (P8-48c stage 3) refuses,
/// before a dev server or a browser, an allow-list that would widen what the pinned certificate vouches for.
///
/// # Errors
/// [`SweepRefusal`].
pub fn prepare_sweep(req: &Request, world: &World<'_>, pin: Option<Sandbox>, device: Option<&str>) -> Result<Prepared, SweepRefusal> {
    let url = req.url.as_str();
    let refused = |state: &str, reason: String, with_states: bool| SweepRefusal { state: state.to_string(), reason, with_states };
    let exe = match discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target) {
        Discovery::Found { exec, .. } => PathBuf::from(exec),
        other => return Err(refused("unverified", no_browser_sentence(&other), true)),
    };
    let allowed = policy::allowed_for(&[], None);
    if let Some(refusal) = policy::check_target(url, &allowed) {
        return Err(refused(policy::STATE, refusal.reason, false));
    }
    if let Some(why) = plan::unsafe_host(url, true) {
        return Err(refused(policy::STATE, format!("{}: {why}. iris opens http and https urls by default", policy::STATE), false));
    }
    let hosts_value = req.allow_hosts.as_ref().map_or(Value::Null, |h| Value::List(h.iter().map(|x| s(x)).collect()));
    let call_hosts = match hostlist::check(&hosts_value, req.allow_internal_hosts, Some(hostlist::MAX_ENTRIES)) {
        Ok(h) => h,
        Err(e) => return Err(refused(hostlist::STATE, e.0, false)),
    };
    if let Some(why) = pin.as_ref().and_then(|sbx| crate::sandbox_pin::policy(sbx, true, &call_hosts)) {
        return Err(refused("refused:sandbox", why, false));
    }
    let (mut window, mut dpr, mut chosen) = (None, req.dpr.max(1), None);
    if let Some(name) = device {
        match emulation::check_device(name) {
            Err(why) => return Err(refused("refused:device", format!("invalid --device: {why}"), false)),
            Ok(d) => {
                if req.dpr_raw.is_some_and(|n| n != 1) {
                    return Err(refused(
                        "refused:device",
                        format!("invalid --device: {name} sets the size, the pixel ratio, the user agent and touch together, so it cannot be combined with --dpr"),
                        false,
                    ));
                }
                window = Some(emulation::device_window(d));
                dpr = emulation::device_launch_dpr(d);
                chosen = Some(d);
            }
        }
    }
    Ok(Prepared { exe, window, dpr, device: chosen, widths: None, blackhole: true, call_hosts, ready: None, pin, app: None })
}

impl Prepared {
    /// The device a sweep was asked for (already validated against the table).
    #[must_use]
    pub fn device(&self) -> Option<&'static emulation::Device> {
        self.device
    }
}

/// The sentence of a verb that answers `paths.chrome_shell()` being `None` with the Python's own words (`prove`, `sweep`, `learn`): `chrome-headless-shell not installed` for a box with no browser
/// and for a missing override (the Python's `None` says no more, and the goldens hold these words), and, for an installed tree iris REFUSES to run (P8-48c review F2), the sentence `doctor` and `shoot`
/// give: the tree is named and iris says it will not run it. A refused tree is never rounded down to "not installed", which tells the operator no browser exists.
fn no_browser_sentence(found: &Discovery) -> String {
    match found {
        Discovery::InstalledRefused { reason } => format!("chrome-headless-shell not installed: {reason}"),
        _ => "chrome-headless-shell not installed".to_string(),
    }
}

/// `paths.chrome_shell()`: the browser this call would use, or the sentence for why there is none (see [`no_browser_sentence`]): the Python's own words for a missing one, and the refused tree
/// named when the install is there and iris will not run it.
///
/// # Errors
/// The sentence the caller puts in its refusal, in its own shape.
pub fn chrome_shell(world: &World<'_>) -> Result<PathBuf, String> {
    match discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target) {
        Discovery::Found { exec, .. } => Ok(PathBuf::from(exec)),
        other => Err(no_browser_sentence(&other)),
    }
}

mod app;
pub use app::{prepare_app, under, url_in, AppRun};
pub(crate) use app::{guard, guard_new_documents, launch, resolver_rule, top_url, AppUp, APP_WINDOW};
mod proving;
pub use proving::{open as open_for_prove, open_for_learn, open_for_record, open_for_record_planned, Learning, Look, OpenError, Proving, Recording, Stop};

fn run_browser(req: &Request, world: &World<'_>, hooks: &Hooks<'_>, prepared: &Prepared) -> Outcome {
    // `verify()`'S ONE CHOKE POINT (`ritual_verify.verify` wraps `_verify` and scrubs EVERY return of it): the browser's memory of what was typed lives here, outside the run, so
    // that no exit of the run, however it is reached, leaves without the scrub (security audit F2 of P8-39: the failure exits after a credential was typed used to skip it)
    run_through_the_door(req, world, |act, scrubbed| match &prepared.app {
        Some(run) => app::run_app(req, world, hooks, prepared, run, act, scrubbed),
        None => run_browser_inner(req, world, hooks, prepared, act, scrubbed),
    })
}

/// [`run_browser`]'s frame, with the run as a parameter so a test can hand it an exit of its own: the memory of what was typed is made here, outside the run, and whatever the run
/// returns leaves through [`through_the_door`].
fn run_through_the_door(req: &Request, world: &World<'_>, run: impl FnOnce(&mut ActState, &std::cell::Cell<bool>) -> Outcome) -> Outcome {
    let mut act = ActState::default();
    let scrubbed_by_the_run = std::cell::Cell::new(false);
    let out = run(&mut act, &scrubbed_by_the_run);
    through_the_door(out, scrubbed_by_the_run.get(), &act.secrets, req.login.as_ref().map(|a| &a.login), world)
}

/// The one door a result leaves [`run_browser`] through (`verify()`): every string of it, keys included, loses every credential value in play (`signin.secrets_for`: the password of this
/// run's `login`, and every value the browser remembers having typed). `already` is the success path, which scrubs before it attaches the film and the keyboard reading (a `--keyboard`
/// walk is attached after the scrub in the frozen Python too, `cli._walk_the_keyboard`, audit F3), and is not scrubbed twice. **Every other exit is scrubbed here and cannot opt out**: a new
/// early return added to the run is covered because the run's own return type is all it can say.
fn through_the_door(out: Outcome, already: bool, typed: &[String], login: Option<&signin::Login>, world: &World<'_>) -> Outcome {
    match out {
        Outcome::Result(v) if !already => {
            let secrets = signin::secrets_for(typed.to_vec(), world.platform, world.env, login);
            if secrets.is_empty() {
                return Outcome::Result(v);
            }
            Outcome::Result(scrubbed(v, &secrets))
        }
        other => other,
    }
}

#[allow(clippy::too_many_lines)]
fn run_browser_inner(req: &Request, world: &World<'_>, hooks: &Hooks<'_>, prepared: &Prepared, act: &mut ActState, scrubbed_by_the_run: &std::cell::Cell<bool>) -> Outcome {
    let (exe, window, blackhole, call_hosts, ready, pin) = (prepared.exe.as_path(), prepared.window, prepared.blackhole, prepared.call_hosts.as_slice(), prepared.ready.as_ref(), prepared.pin.as_ref());
    let url = req.url.as_str();
    let raised = |what: &str, call_hosts: &[String]| {
        Outcome::Result(result::unverified(&Unverified {
            window,
            call_allow_hosts: call_hosts,
            ..Unverified::new(url, &result::say_widened(&format!("this run raised {what}"), call_hosts, blackhole, &[]), blackhole)
        }))
    };

    // 6. THE PREFLIGHT, asked first by `_run_browser` and again by `_verify` when it said no (a target that came up in between is said so).
    let config = dirs::config_dir(world.platform, world.env).unwrap_or_default();
    let sandboxes_file = iris_os::path::separated(&config, "sandboxes.json");
    let first = match sandbox::preflight(url, preflight::TIMEOUT, pin, &sandboxes_file) {
        Ok(p) => p,
        Err(e) => return raised(&format!("ValueError: {}", e.0), call_hosts),
    };
    let profiles_dir = iris_os::path::separated(&config, "profiles");
    let table = localprofiles::read(&profiles_dir);
    let entries: Vec<Served> = plan::entries_for(&table, req.named_profile.as_deref());
    let local_hosts = plan::local_allow_hosts_for_url(url, &entries);
    if !first.ok {
        let pf = match sandbox::preflight(url, preflight::TIMEOUT, pin, &sandboxes_file) {
            Ok(second) if second.ok => {
                let reason = format!("the target was unreachable when iris looked and answered {} a moment later; nothing was captured", second.status.map_or_else(|| "None".to_string(), |st| st.to_string()));
                Preflight { ok: false, reason: Some(reason), ..second }
            }
            Ok(second) => second,
            Err(e) => return raised(&format!("ValueError: {}", e.0), call_hosts),
        };
        if let Some(v) = result::preflight_failed(url, &pf, window, blackhole, None, call_hosts, &local_hosts) {
            return Outcome::Result(v);
        }
    }
    let pf = first;
    let widened = hostlist::merge(&[call_hosts, &local_hosts]);

    // The plan is made ONCE: the flag Chrome gets and the rule the verdict reports are the one value.
    let plan = match sandbox::plan_run(url, blackhole, call_hosts, req.allow_internal_hosts, &entries, pin, &sandboxes_file) {
        Ok(p) => p,
        Err(what) => return raised(&what, call_hosts),
    };
    let refused = |reason: String, busy: Option<Value>, unavailable: Option<Value>| {
        Outcome::Result(result::unverified(&Unverified {
            preflight: Some(&pf),
            window,
            busy,
            slots_unavailable: unavailable,
            resolver_rule: plan.rule.as_deref(),
            call_allow_hosts: &widened,
            ..Unverified::new(url, &result::say_widened(&reason, call_hosts, blackhole, &local_hosts), blackhole)
        }))
    };
    let failed = |why: String| refused(format!("browser failed during capture: {why}"), None, None);
    // `refused:sandbox` (D-14): the one answer a pinned run gives when its certificate store cannot be made, or when the document came under a certificate that is not
    // the pin's (`sandbox_pin::Check`)
    let refuse_pin = |why: &str| Outcome::Result(sandbox_refused(url, &pf, window, plan.rule.as_deref(), &widened, call_hosts, blackhole, &local_hosts, why));

    // 7. THE LAUNCH. The armed test clock refuses FIRST (C-30): nothing is spawned, opened or created, before any existence check, slot or profile.
    if testclock::arm(world.env).is_some() {
        return refused(testclock::refusal("start a browser"), None, None);
    }
    if !exe.exists() {
        return failed(format!("chrome-headless-shell not found at {}", exe.display()));
    }
    let slot = if slots::disabled(&SlotEnv(world.env)) {
        None
    } else {
        let sessions = match dirs::sessions_file(world.platform, world.env) {
            Ok(f) => f,
            Err(e) => return refused(format!("refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: no state location ({e:?}). {SLOTS_FIX}"), None, None),
        };
        let dir = slots::slot_dir(Path::new(&sessions));
        let (k, _) = slots::slot_count(&SlotEnv(world.env), slots::default_slots());
        let (wait, _) = slots::slot_wait(&SlotEnv(world.env));
        match slots::acquire(&dir, k, Duration::from_secs_f64(wait)) {
            Ok(slot) => Some(slot),
            Err(NoSlot::Busy { slots: n, waited, holders }) => {
                let (info, message) = busy_value(n, waited, wait, &holders);
                return refused(message, Some(info), None);
            }
            Err(NoSlot::Unavailable { dir, reason, .. }) => {
                let cause = text::printable(&reason, None).into_string();
                let info = Value::Dict(vec![("dir".to_string(), s(&dir.to_string_lossy())), ("reason".to_string(), s(&reason))]);
                return refused(format!("refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: {cause}. {SLOTS_FIX}"), None, Some(info));
            }
        }
    };
    let tmp = match dirs::temp_dir(world.env) {
        Ok(t) => PathBuf::from(t),
        Err(e) => return failed(format!("no usable temporary directory ({e:?})")),
    };
    let profile = match ProfileDir::create(&tmp) {
        Ok(p) => p,
        Err(e) => return failed(format!("could not make a profile directory in {}: {e}", tmp.display())),
    };
    // the slot may have been a long wait: what is about to run is judged again, now
    if let Err(why) = world.recheck(exe) {
        // what was measured before the wait stays, as in the slot refusals above
        return Outcome::Result(result::unverified(&Unverified {
            preflight: Some(&pf),
            window,
            resolver_rule: plan.rule.as_deref(),
            call_allow_hosts: &widened,
            arm: Some("refused:no-browser"),
            ..Unverified::new(url, &result::say_widened(&why, call_hosts, blackhole, &local_hosts), blackhole)
        }));
    }
    let mut opts = LaunchOptions::new(exe, profile.path());
    let (w, h) = window.unwrap_or((1280, 800));
    opts.window = (u32::try_from(w).unwrap_or(u32::MAX), u32::try_from(h).unwrap_or(u32::MAX));
    opts.dpr = i64::from(prepared.dpr.max(1));
    opts.extra_args = plan.args.clone();
    opts.dialogs = DialogPolicy::Dismiss;
    // D-14: a pinned run gives the browser a private HOME inside its profile directory with the pinned certificate (and only it) trusted there, so Chrome checks every
    // connection, the host name included, against that certificate, and holds the document's certificate against the pin as it commits (`sandbox_pin::arm`, the one step every
    // sandbox launch takes). Nothing is launched when the store cannot be built (the profile directory goes with its HOME)
    let check: Option<Check> = match crate::sandbox_pin::arm(profile.path(), plan.pin.as_ref().or(pin), &mut opts) {
        Ok(c) => c,
        Err(why) => return refuse_pin(&why),
    };
    let args = match opts.args() {
        Ok(a) => a,
        Err(e) => return failed(e.to_string()),
    };
    // No handshake of its own: the Python's first question is the attach, and a browser that never answers it is a timeout there.
    let browser = match Browser::open_pipe_env(exe, args.clone(), &opts.env, DialogPolicy::Dismiss, false) {
        Ok(b) => b,
        Err(e) => return failed(format!("failed to start {}: {e}", exe.display())),
    };
    let live = Live { browser, slot, profile };
    {
        // what iris told the browser to look like, kept on it the way the Python keeps `b.window` and `b.dpr`: every pixel reader divides by these
        let mut st = live.browser.emulated();
        st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
        st.dpr = Some(opts.dpr as f64);
    }
    if let Some(observe) = hooks.launched {
        observe(&Launched { pid: live.browser.pid(), profile_dir: live.profile.path().to_path_buf(), slot: live.slot.as_ref().map(slots::Slot::index), exe: exe.to_path_buf(), args });
    }
    let b = &live.browser;
    let page = match b.attach_page(Deadline::after(ATTACH_BUDGET)) {
        Ok(p) => p,
        Err(e) => return failed(failure_text(&e, ATTACH_BUDGET)),
    };
    // downloads are DENIED and reported (a download is observed and never saved), and targets are discovered; both best effort, as the Python's
    let _ = b.call(None, "Browser.setDownloadBehavior", iris_cdp::codec::dict(vec![("behavior", s("deny")), ("eventsEnabled", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
    let _ = b.call(None, "Target.setDiscoverTargets", iris_cdp::codec::dict(vec![("discover", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));

    // 7b. THE DEVICE (P6-28), applied after the attach and BEFORE the first navigation, and READ BACK before anything is judged: the override then holds for
    // every document the target loads, and a verdict about a page rendered at the wrong size and user agent is a verdict about nothing the caller asked for.
    let mut device_block: Option<Value> = None;
    if let Some(d) = prepared.device {
        let mut dev = emulation::apply_device(b, &page, d, None);
        emulation::read_back_device(b, &page, &mut dev, None);
        if dev.get("read_back") != Some(&Value::Bool(true)) {
            let why = dev.get("reason").and_then(Value::as_str).unwrap_or("None").to_string();
            let reason = format!("the device {} was asked and NOT read back ({why}), so nothing was captured", d.name);
            let mut bad = result::unverified(&Unverified {
                preflight: Some(&pf),
                window,
                resolver_rule: plan.rule.as_deref(),
                call_allow_hosts: &widened,
                arm: Some("unverified:device"),
                ..Unverified::new(url, &result::say_widened(&reason, call_hosts, blackhole, &local_hosts), blackhole)
            });
            result::set(&mut bad, "device", dev);
            return Outcome::Result(bad);
        }
        device_block = Some(dev);
    }

    // 8. THE NAVIGATION, bounded at 30 s: Page.navigate answers on commit (T-02), and its answer arrives before its own frameNavigated (T-03),
    // so "no document" is read from the loader's life in the ordered log and never from what was seen at the moment of the answer.
    //
    // THE NETWORK AND THE CONSOLE ARE ARMED BEFORE THE FIRST NAVIGATION (`_netwatch.arm` then `arm_console`: both enable their domain and clear the
    // slate), or the requests that built the page and the errors it threw at document start are already gone. The mark is the log's end after both.
    let mark = match arm_watch(b, &page, act) {
        Ok(m) => m,
        Err(e) => return failed(failure_text(&e, ATTACH_BUDGET)),
    };
    let (answer, refused_by_pin) = navigate_pinned(b, &page, url, check.as_ref());
    if let Some(why) = refused_by_pin {
        return refuse_pin(&why);
    }
    match answer {
        Ok(_) => {
            // SIGN IN BEFORE ANYTHING IS JUDGED, and after the console and the network are armed so a login that throws is not invisible (`_verify`). One browser, one
            // user-data-dir: the session survives into the capture. `act` is the browser's memory of what was typed (`b._iris_typed_secrets`), carried on to `--after`.
            let mut pf_run = pf.clone();
            let mut login_value: Option<Value> = None;
            let mut mark = mark;
            if let Some(ask) = &req.login {
                match sign_in_phase(b, &page, req, ask, world, url, check.as_ref(), act, &mut pf_run, false) {
                    Phase::Done(result, armed) => {
                        login_value = Some(result);
                        mark = armed;
                    }
                    Phase::Pin(why) => return refuse_pin(&why),
                    Phase::Fail(why) => return failed(why),
                    Phase::Raised(what) => return raised(&what, call_hosts),
                    Phase::NoDocument(nav, result) => {
                        let mut none = result::no_document(url, &pf_run, &nav, window, blackhole, plan.rule.as_deref(), call_hosts, &local_hosts);
                        with_device(&mut none, b, device_block.as_ref());
                        result::set(&mut none, "login", result);
                        film_not_taken(&mut none, req);
                        return Outcome::Result(none);
                    }
                }
            }
            watched(b, &page, req, ready, mark, url, &plan.effective, world, hooks, &Facts { preflight: &pf_run, window, blackhole, widened: &widened, call_hosts, local_hosts: &local_hosts, rule: plan.rule.as_deref(), device: device_block.as_ref(), check: check.as_ref(), login: login_value.as_ref(), scrubbed: scrubbed_by_the_run, fail_raw: None, pin_raw: None, app: None }, act)
        }
        Err(e) => match navigation_of(url, &e) {
            Some(nav) => {
                let mut none = result::no_document(url, &pf, &nav, window, blackhole, plan.rule.as_deref(), call_hosts, &local_hosts);
                with_device(&mut none, b, device_block.as_ref());
                film_not_taken(&mut none, req);
                Outcome::Result(none)
            }
            None => failed(failure_text(&e, NAVIGATE_BUDGET)),
        },
    }
}

/// `signin.scrub_result` at the one door a verdict leaves through (`verify()`'s choke point): every string of the result, keys included, loses every credential value in play.
fn scrubbed(result: Value, secrets: &[String]) -> Value {
    let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
    script_signin::scrub_result(&result, &held, "login")
}

/// `_netwatch.arm(b)` then `arm_console(b)`: both enable their domain and clear the slate (and the dialog log), and the mark is the log's end after both.
///
/// **THE ACT STATE IS TOLD** (`netwatch.arm`'s `note_network_on`, P8-39 review finding 1): the run's evidence reads the Network domain, so a `wait until network-idle` in a login or `--after` flow must
/// leave it on. `act` is the state those flows run on; without this the wait borrowed the domain and switched it OFF at its end, and the requests after it were never counted.
fn arm_watch(b: &Browser, page: &Page, act: &mut ActState) -> Result<iris_cdp::Cursor, CdpError> {
    let mark = b.call(Some(&page.session), "Network.enable", iris_cdp::codec::dict(vec![]), Deadline::after(ATTACH_BUDGET)).map(|_| ()).and_then(|()| console::arm(b, page))?;
    act.note_network_on(b);
    Ok(mark)
}

/// How the sign-in phase ended.
enum Phase {
    /// The login's result (`signin_result`, with the sign-in page's own console and dialogs filed under it) and the mark armed at the login boundary.
    Done(Value, iris_cdp::Cursor),
    /// A pinned run's document came under a certificate that is not the pin's.
    Pin(String),
    /// `browser failed during capture: ...`.
    Fail(String),
    /// Something the Python raises that nothing under it catches: `this run raised ...`.
    Raised(String),
    /// The ROUTE, loaded again after a sign-in that succeeded, produced no document.
    NoDocument(Navigation, Value),
}

/// A door's raise as the run words it: a browser failure is `browser failed during capture`, anything else is a named raise. Every credential value is taken out first.
fn raise_phase(r: &Raise, secrets: &[String]) -> Phase {
    let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let clean = |t: &str| match script_signin::scrub_whole(&Value::Str(t.to_string()), &held) {
        Value::Str(s) => s,
        _ => String::new(),
    };
    match r {
        Raise::Browser { message, .. } => Phase::Fail(clean(message)),
        Raise::Dialog { .. } => Phase::Raised("DialogOpen: a JavaScript dialog is open".to_string()),
        Raise::Refusal { state, reason, .. } => Phase::Raised(clean(&format!("{state}: {reason}"))),
        Raise::ValueError(m) => Phase::Raised(clean(&format!("ValueError: {m}"))),
        Raise::Other { class, message } => Phase::Raised(clean(&format!("{class}: {message}"))),
        _ => Phase::Raised("an interrupt".to_string()),
    }
}

/// The sign-in half of `_verify` (between the first navigation and the bounce): sign in WHERE THE FORM IS, replay the recorded flow with the credential resolved by KEY, file the
/// sign-in page's console and dialogs under `login`, and when it worked leave and come back so the route is a fresh document load inside the re-armed window.
#[allow(clippy::too_many_arguments)]
fn sign_in_phase(b: &Browser, page: &Page, req: &Request, ask: &LoginAsk, world: &World<'_>, url: &str, check: Option<&Check>, act: &mut ActState, pf: &mut Preflight, established: bool) -> Phase {
    let roots = req.flow_roots.clone().unwrap_or_default();
    // A protected route does not have to show a login form to an anonymous visitor, and a remote app's may not: sign in where the form is.
    let mut nav_fault: Option<Navigation> = None;
    // `login_established` (a `prove` run on a browser that already signed in): the session is CHECKED where iris stands, never navigated to the sign-in page a live session redirects away from
    if let Some(login_url) = ask.url.as_deref().filter(|lu| !established && !lu.is_empty() && *lu != url) {
        let (answer, refused) = navigate_pinned(b, page, login_url, check);
        if let Some(why) = refused {
            return Phase::Pin(why);
        }
        if let Err(e) = answer {
            match navigation_of(login_url, &e) {
                // THE SIGN-IN URL IS A FILE (or a 204): there is no form to fill, and the reader is told the sign-in page was not a page
                Some(n) => nav_fault = Some(n),
                None => return Phase::Fail(failure_text(&e, NAVIGATE_BUDGET)),
            }
        }
    }
    let mut result = if let Some(n) = &nav_fault {
        Value::Dict(vec![("state".to_string(), s("failed")), ("reason".to_string(), Value::Str(format!("iris could not reach the sign-in page, so it never signed in: {}", n.reason)))])
    } else {
        // THE SIGN-IN PAGE GETS THE SETTLE BUDGET TOO: the login replay resolves its locators at observe's own default, and a form that mounts behind a navbar is not there yet
        if req.settle.is_some_and(|st| st != 0.0) {
            let mut reads = PageReads::new(b, page);
            let _ = settle::wait_for_capture(&mut reads, &RealClock::new(), req.settle);
        }
        let mut d = RealDrive::new(b, page, act);
        let mut hooks = RealHooks::new(world.env);
        let ctx = signin::Ctx { platform: world.platform, env: world.env, roots: &roots };
        match signin::perform(&mut d, &mut hooks, &ctx, &ask.login, &ask.login.flow, established, None) {
            Ok(v) => v,
            Err(raise) => return raise_phase(&raise, &signin::secrets_for(act.secrets.clone(), world.platform, world.env, Some(&ask.login))),
        }
    };
    // The sign-in page's own console, scrubbed WHOLE and then cut (the password is known here), and its dropped-event count and dialogs: filed against the phase they belong to
    let secrets = signin::secrets_for(act.secrets.clone(), world.platform, world.env, Some(&ask.login));
    let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let (kept, dropped) = b.evidence();
    let events: Vec<&iris_cdp::log::EventData> = kept.iter().map(AsRef::as_ref).collect();
    let errors = Value::List(console::render(&console::collect_events(&events, Some(url))).into_iter().map(Value::Str).collect());
    let Value::List(cleaned) = script_signin::scrub_whole(&errors, &held) else { return Phase::Raised("a scrub that did not return a list".to_string()) };
    result::set(&mut result, "console_errors", Value::List(cleaned.iter().map(|e| Value::Str(console::bound(&iris_script::pyrepr::str_of(e)))).collect()));
    if dropped > 0 {
        result::set(&mut result, "dropped_events", Value::Int(i64::try_from(dropped).unwrap_or(i64::MAX)));
    }
    let (login_dialogs, _) = b.dialog_log();
    if !login_dialogs.is_empty() {
        result::set(&mut result, "dialogs", dialogs::value(&login_dialogs));
    }
    let signed = |r: &Value| r.get("state").and_then(Value::as_str) == Some("signed-in");
    if signed(&result) {
        // AWAY FIRST, so the return trip is a REAL DOCUMENT LOAD: a same-document navigation never re-fetches the shell, and every request the route's own document made would
        // happen before the re-arm below and be wiped by it (a `fail:` turning into a not-fail with no log line is the worst direction available)
        let (answer, refused) = navigate_pinned(b, page, "about:blank", check);
        if let Some(why) = refused {
            return Phase::Pin(why);
        }
        if let Err(e) = answer {
            match navigation_of("about:blank", &e) {
                Some(n) => {
                    result::set(&mut result, "state", s("failed"));
                    result::set(&mut result, "reason", Value::Str(format!("iris signed in but could not leave the sign-in page: the away page is not a page ({}), so the route that follows would not be a fresh load", n.reason)));
                }
                None => return Phase::Fail(failure_text(&e, NAVIGATE_BUDGET)),
            }
        }
    }
    // RE-ARM AT THE LOGIN BOUNDARY: the sign-in page's errors and failed requests must not be attributed to the route
    let mark = match arm_watch(b, page, act) {
        Ok(m) => m,
        Err(e) => return Phase::Fail(failure_text(&e, ATTACH_BUDGET)),
    };
    if signed(&result) {
        let (answer, refused) = navigate_pinned(b, page, url, check);
        if let Some(why) = refused {
            return Phase::Pin(why);
        }
        if let Err(e) = answer {
            return match navigation_of(url, &e) {
                Some(n) => Phase::NoDocument(n, result),
                None => Phase::Fail(failure_text(&e, NAVIGATE_BUDGET)),
            };
        }
        if let Some(st) = pf.status.filter(|st| *st == 401 || *st == 403) {
            // THE PREFLIGHT WAS ANONYMOUS AND IS NOW STALE: 401/403 to an anonymous visitor is the ordinary shape of the protected routes a sign-in exists to reach. iris does not
            // re-probe (a second anonymous GET answers the same), so it stops claiming a status rather than claiming a wrong one.
            pf.status = None;
            pf.reason = Some(format!("the pre-login probe answered {st}, which is expected for a route behind a login; iris signed in and makes no status claim"));
        }
    }
    Phase::Done(result, mark)
}

/// Why a one-shot session was not opened: the named state `open_session` answers (`refused:scheme`, `refused:no-browser`, `unreachable`, `refused:busy`,
/// `refused:slots-unavailable`, `refused:no-document`, `open-failed`) and the sentence it says.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenFailure {
    pub state: String,
    pub reason: String,
}

fn fail(state: &str, reason: String) -> OpenFailure {
    OpenFailure { state: state.to_string(), reason }
}

/// A one-shot session as `session.open_session(held=False)` makes one for a verb that looks and closes inside one call (`baseline --url`): a browser on the pipe
/// with a contained profile directory, a slot of the box-wide pool, the page navigated and its dialogs DISMISSED (a one-shot has no verb to answer with). Dropping
/// it is the teardown: the browser first, then the slot, then the profile directory.
///
/// The Python also writes a registry record and an artifact directory for it and removes both at the close; nothing that survives the call differs, and a
/// process that dies mid-call leaves a browser the pipe's EOF ends (T-25) where the Python left a record for the reaper. The record is not written here.
pub struct Opened {
    live: Live,
    page: Page,
    /// D-14: the leaf check of a run that pinned a sandbox. The first load went through it; a caller that navigates this browser again goes through [`Opened::navigate`].
    check: Option<Check>,
    /// `"s%d" % b.pid`: what the result calls this session.
    pub sid: String,
    /// The hosts the browser's resolver rule was widened by (a profile file's list for this origin, the call's): `isolation` names them.
    pub allow_hosts: Vec<String>,
    pub blackhole: bool,
}

impl Opened {
    #[must_use]
    pub fn browser(&self) -> &Browser {
        &self.live.browser
    }

    #[must_use]
    pub fn page(&self) -> &Page {
        &self.page
    }

    /// `Page.navigate` as a pinned run makes it (D-14): the document's certificate is read as it commits, and the second answer is the refusal sentence when it is not the pin's.
    pub fn navigate(&self, url: &str) -> (Result<iris_cdp::Navigated, CdpError>, Option<String>) {
        navigate_pinned(&self.live.browser, &self.page, url, self.check.as_ref())
    }

    /// `session.close_session(sid)["state"]` for a browser this process spawned and holds: it is ended here, so the state is `closed`.
    #[must_use]
    pub fn close(self) -> &'static str {
        drop(self);
        "closed"
    }

    /// `hostlist.isolation(widened, blackhole)`: `default`, `widened`, `widened-to-internal` or `off`.
    #[must_use]
    pub fn isolation(&self) -> &'static str {
        hostlist::isolation(&self.allow_hosts, self.blackhole)
    }
}

/// `session.open_session(url, dpr=, window=, held=False, allow_schemes=)`: open a one-shot session, in the order the frozen Python does: the target policy, the
/// browser, the preflight, the launch (the slot, the contained profile directory, the pipe), the attach and the navigation. Every outcome is a named state.
///
/// # Errors
/// The state and sentence of the refusal.
pub fn open_for_session(req: &Request, world: &World<'_>, window: Option<(i64, i64)>, dpr: u32) -> Result<Opened, OpenFailure> {
    let url = req.url.as_str();
    let blackhole = !req.allow_all_hosts;
    let allowed = policy::allowed_for(&req.allow_schemes, world.scheme_env.as_deref());
    if let Some(refusal) = policy::check_target(url, &allowed) {
        return Err(fail(policy::STATE, refusal.reason));
    }
    let exe = match discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target) {
        Discovery::Found { exec, .. } => PathBuf::from(exec),
        Discovery::OverrideMissing { value } => return Err(fail("refused:no-browser", format!("chrome-headless-shell not installed: {}={value}, and iris cannot see anything there", discover::IRIS_CHROME_ENV))),
        Discovery::InstalledRefused { reason } => return Err(fail("refused:no-browser", format!("chrome-headless-shell not installed: {reason}"))),
        _ => return Err(fail("refused:no-browser", "chrome-headless-shell not installed; run: iris browser install".to_string())),
    };
    let config = dirs::config_dir(world.platform, world.env).unwrap_or_default();
    let sandboxes_file = iris_os::path::separated(&config, "sandboxes.json");
    let pf = match sandbox::preflight(url, preflight::TIMEOUT, None, &sandboxes_file) {
        Ok(p) => p,
        Err(e) => return Err(fail("open-failed", format!("browser failed while opening the session: ValueError: {}", e.0))),
    };
    if !pf.ok {
        return Err(fail("unreachable", pf.reason.unwrap_or_else(|| "target did not answer".to_string())));
    }
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    let entries: Vec<Served> = plan::entries_for(&table, None);
    let local_hosts = plan::local_allow_hosts_for_url(url, &entries);
    let plan = sandbox::plan_run(url, blackhole, &[], req.allow_internal_hosts, &entries, None, &sandboxes_file).map_err(|what| fail("open-failed", format!("browser failed while opening the session: {what}")))?;
    let failed = |why: String| fail("open-failed", format!("browser failed while opening the session: {why}"));
    if testclock::arm(world.env).is_some() {
        return Err(failed(testclock::refusal("start a browser")));
    }
    if !exe.exists() {
        return Err(failed(format!("chrome-headless-shell not found at {}", exe.display())));
    }
    let slot = if slots::disabled(&SlotEnv(world.env)) {
        None
    } else {
        let sessions = dirs::sessions_file(world.platform, world.env).map_err(|e| fail("refused:slots-unavailable", format!("refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: no state location ({e:?}). {SLOTS_FIX}")))?;
        let dir = slots::slot_dir(Path::new(&sessions));
        let (k, _) = slots::slot_count(&SlotEnv(world.env), slots::default_slots());
        let (wait, _) = slots::slot_wait(&SlotEnv(world.env));
        match slots::acquire(&dir, k, Duration::from_secs_f64(wait)) {
            Ok(slot) => Some(slot),
            Err(NoSlot::Busy { slots: n, waited, holders }) => return Err(fail("refused:busy", busy_value(n, waited, wait, &holders).1)),
            Err(NoSlot::Unavailable { reason, .. }) => {
                let cause = text::printable(&reason, None).into_string();
                return Err(fail("refused:slots-unavailable", format!("refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: {cause}. {SLOTS_FIX}")));
            }
        }
    };
    let tmp = dirs::temp_dir(world.env).map(PathBuf::from).map_err(|e| failed(format!("no usable temporary directory ({e:?})")))?;
    let profile = ProfileDir::create(&tmp).map_err(|e| failed(format!("could not make a profile directory in {}: {e}", tmp.display())))?;
    world.recheck(&exe).map_err(|why| fail("refused:no-browser", why))?;
    let mut opts = LaunchOptions::new(exe.clone(), profile.path());
    let (w, h) = window.unwrap_or((1280, 800));
    opts.window = (u32::try_from(w).unwrap_or(u32::MAX), u32::try_from(h).unwrap_or(u32::MAX));
    opts.dpr = i64::from(dpr.max(1));
    opts.extra_args = plan.args.clone();
    opts.dialogs = DialogPolicy::Dismiss;
    // D-14 (security audit F1 of P8-39): a sandbox target takes the same pin a verify does, the private certificate store and the leaf check on every document load
    let check = crate::sandbox_pin::arm(profile.path(), plan.pin.as_ref(), &mut opts).map_err(|why| fail("refused:sandbox", format!("sandbox profile refused: {why}; no session was opened")))?;
    let args = opts.args().map_err(|e| failed(e.to_string()))?;
    let browser = Browser::open_pipe_env(&exe, args, &opts.env, DialogPolicy::Dismiss, false).map_err(|e| failed(format!("failed to start {}: {e}", exe.display())))?;
    let live = Live { browser, slot, profile };
    {
        let mut st = live.browser.emulated();
        st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
        st.dpr = Some(opts.dpr as f64);
        st.binary = Some(exe.to_string_lossy().into_owned());
        st.swiftshader = opts.swiftshader;
    }
    let b = &live.browser;
    let page = b.attach_page(Deadline::after(ATTACH_BUDGET)).map_err(|e| failed(failure_text(&e, ATTACH_BUDGET)))?;
    let _ = b.call(None, "Browser.setDownloadBehavior", iris_cdp::codec::dict(vec![("behavior", s("deny")), ("eventsEnabled", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
    let _ = b.call(None, "Target.setDiscoverTargets", iris_cdp::codec::dict(vec![("discover", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
    if let Some(c) = &check {
        c.arm_network(b, &page).map_err(|e| failed(failure_text(&e, ATTACH_BUDGET)))?;
    }
    let (answer, refused_by_pin) = navigate_pinned(b, &page, url, check.as_ref());
    if let Some(why) = refused_by_pin {
        return Err(fail("refused:sandbox", format!("sandbox profile refused: {why}; no session was opened")));
    }
    if let Err(e) = answer {
        return Err(match navigation_of(url, &e) {
            // A SESSION ON A FILE IS A SESSION ON NOTHING: the tab is still `about:blank`, so a reading would describe a blank page the caller believes is
            // the url they named
            Some(nav) => fail("refused:no-document", format!("{}; no session was opened", nav.reason)),
            None => failed(failure_text(&e, NAVIGATE_BUDGET)),
        });
    }
    let sid = format!("s{}", live.browser.pid());
    let allow_hosts = hostlist::merge(&[&local_hosts]);
    Ok(Opened { live, page, check, sid, allow_hosts, blackhole })
}

/// A `--film` over an answer that came from a navigation that produced no document (`cli._run_browser`: `film_seconds is not None and res.get("navigation")`).
/// NOTHING TO FILM: the tab is showing the document it was already on, so a contact sheet of it would be a picture of the wrong thing under a verdict about a
/// file (P7-12). Said on the film's own key: `film: null` elsewhere means nobody asked for one.
fn film_not_taken(result: &mut Value, req: &Request) {
    if req.film_seconds.is_some() {
        result::set(result, "film", filmstrip::result("unverified:filmstrip", "no film was taken: the navigation produced no document, so there is no page on screen to film", &[]));
    }
    keyboard_not_taken(result, req);
}

/// A `--keyboard` over an answer that came from a navigation that produced no document (`cli._walk_the_keyboard`: `res.get("navigation")`): no page to press Tab in. The key follows the film's.
fn keyboard_not_taken(result: &mut Value, req: &Request) {
    if req.keyboard {
        result::set(result, "keyboard", keyboard::unread("the navigation produced no document, so there was no page to press Tab in", None));
    }
}

/// What `ritual._verify` does between the navigation and the readings of the checks: the settle watch (always: `settle=None` is the old
/// sleep-and-capture timing), the readiness wait, and the console and network evidence of the run so far.
///
/// `hosts` is the plan's EFFECTIVE list (`preflight.plan(...)[2]`: the profile serving the origin, shipped or local, UNION the call's list), the one
/// the Python scopes the network arm with (`cli.cmd_shoot` hands it to `ritual.verify(allow_hosts=...)`). It is NOT the reporting list
/// (`call_allow_hosts`: the call's plus a local file's), which leaves out a shipped profile's: a host the resolver rule spares is a host whose
/// failure counts, or the permission is an amnesty (`netwatch.in_scope`).
#[allow(clippy::too_many_arguments)]
fn watched(b: &Browser, page: &iris_cdp::Page, req: &Request, ready: Option<&(ready::Spec, Option<f64>)>, mark: iris_cdp::Cursor, url: &str, hosts: &[String], world: &World<'_>, hooks: &Hooks<'_>, facts: &Facts<'_>, act: &mut ActState) -> Outcome {
    let clock = RealClock::new();
    let mut reads = PageReads::new(b, page);
    // A READ THE PYTHON DOES NOT GUARD that the browser would not answer is `BrowserError` there: `cli._run_browser` words it
    let failed_text = |why: &str| {
        if let Some(cell) = facts.fail_raw {
            *cell.borrow_mut() = Some(why.to_string());
        }
        Outcome::Result(result::unverified(&Unverified {
            preflight: Some(facts.preflight),
            window: facts.window,
            resolver_rule: facts.rule,
            call_allow_hosts: facts.widened,
            ..Unverified::new(url, &result::say_widened(&format!("browser failed during capture: {why}"), facts.call_hosts, facts.blackhole, facts.local_hosts), facts.blackhole)
        }))
    };
    let failed = |e: &CdpError| failed_text(&failure_text(e, NAVIGATE_BUDGET));

    // THE BOUNCE (`_verify`): the first mount is read BEFORE it (after its own settle watch, which spends the whole budget too), then the route is left and
    // loaded again three times. What was read is the baseline `fail:remount` compares against. The final watch below is the one whose stillness is
    // reported, and `watched` is the SUM.
    let mut pre: Option<verify::Pre> = None;
    if req.bounce {
        let first = settle::wait_for_capture(&mut reads, &clock, req.settle);
        let census = canvas::census(b, page, None);
        let png = match visual::screenshot(b, page, 30.0) {
            Ok(p) => p,
            Err(e) => return failed(&e),
        };
        // a first mount read through a full event buffer is not a baseline: `None` is "not measured", and `judge` never reads it as clean
        let (kept, dropped) = b.evidence();
        let events: Vec<&iris_cdp::log::EventData> = kept.iter().map(AsRef::as_ref).collect();
        let console_errors = (dropped == 0).then(|| console::render(&console::collect_events(&events, Some(url))));
        let dom = match verify::dom_reading(b, page) {
            Ok(d) => d.state,
            Err(e) => return failed(&e),
        };
        let canvas_paint = canvas::paint(b, page);
        for _ in 0..3 {
            for hop in ["about:blank", url] {
                // every load of the route is read on its own (`sandbox_pin::Check`): the bounce loads it three more times, and the judge reads the last
                let (answer, refused_by_pin) = navigate_pinned(b, page, hop, facts.check);
                if let Some(why) = refused_by_pin {
                    if let Some(cell) = facts.pin_raw {
                        *cell.borrow_mut() = Some(why.clone());
                    }
                    return Outcome::Result(sandbox_refused(url, facts.preflight, facts.window, facts.rule, facts.widened, facts.call_hosts, facts.blackhole, facts.local_hosts, &why));
                }
                if let Err(e) = answer {
                    return match navigation_of(url, &e) {
                        Some(nav) => {
                            // A HOP THAT PRODUCED NO DOCUMENT is a `no_document` answer the film key is read off (`cli._run_browser`: `film_seconds is not None and
                            // res.get("navigation")`), whichever navigation it was: the first, or a hop of the bounce (a server that answered differently the second time).
                            let mut none = result::no_document(url, facts.preflight, &nav, facts.window, facts.blackhole, facts.rule, facts.call_hosts, facts.local_hosts);
                            with_device(&mut none, b, facts.device);
                            if let Some(l) = facts.login {
                                result::set(&mut none, "login", l.clone());
                            }
                            film_not_taken(&mut none, req);
                            Outcome::Result(none)
                        }
                        None => failed(&e),
                    };
                }
            }
        }
        pre = Some(verify::Pre { settled: first.settled, watched: first.watched, png: Some(png), console_errors, dom: Some(dom), canvas: canvas_paint, census });
    }
    // THE STATE THE CALLER ASKED ABOUT (`--after`), opened between the navigation and the capture and AFTER any bounce (a bounce navigates away and back, which would destroy a
    // state opened before it), and after the sign-in (a flow replayed against a sign-in page fails at its first locator; `judge` ranks the login arm above this one).
    let mut after_result: Option<Value> = None;
    let mut landed_url: Option<String> = None;
    if let Some(path) = &req.after {
        // THE SETTLE BUDGET REACHES THE FLOW: `locators.resolve` otherwise resolves at observe's own default whatever the caller asked for
        if req.settle.is_some_and(|st| st != 0.0) {
            let _ = settle::wait_for_capture(&mut reads, &clock, req.settle);
        }
        let mut d = RealDrive::new(b, page, act);
        // WHERE THE DOCUMENT LANDED, before the flow moves it: `moved` is a question about the route iris was asked for, and a flow that navigates does so on purpose
        landed_url = Some(crate::wait::current_url(&mut d, 15.0).unwrap_or_default());
        let not_signed_in = facts.login.is_some_and(|l| l.get("state").and_then(Value::as_str) != Some("signed-in"));
        after_result = Some(if not_signed_in {
            // DO NOT DISPATCH AT A SIGN-IN PAGE: a flow recorded against the signed-in app aims clicks and keystrokes at whatever the sign-in page has under those roles
            Value::Dict(vec![
                ("state".to_string(), s("refused")),
                ("flow".to_string(), Value::Null),
                ("reason".to_string(), Value::Str(format!("iris did not replay {path}: the sign-in did not succeed, so the flow would have been dispatched at the sign-in page rather than at the app"))),
            ])
        } else {
            let st = b.emulated();
            let (window, dpr, device) = (st.window, st.dpr, st.device.clone());
            drop(st);
            let head = flow::Head {
                route: Value::Str(url.to_string()),
                viewport: window.map_or(Value::Null, |(w, h)| Value::List(vec![Value::Int(w), Value::Int(h)])),
                dpr: dpr.map_or(Value::Null, |x| if x.fract() == 0.0 { Value::Int(x as i64) } else { Value::Float(x) }),
                device: device.map_or(Value::Null, Value::Str),
                ..flow::Head::default()
            };
            let header = flow::header(&head);
            let roots = req.flow_roots.clone().unwrap_or_default();
            let mut hooks = RealHooks::new(world.env);
            match after::perform(&mut d, &mut hooks, &roots, path, None, Some(url), Some(&header)) {
                Ok(v) => v,
                Err(raise) => {
                    let secrets = signin::secrets_for(act.secrets.clone(), world.platform, world.env, req.login.as_ref().map(|a| &a.login));
                    return match raise_phase(&raise, &secrets) {
                        Phase::Fail(why) => failed_text(&why),
                        Phase::Raised(what) => failed_text(&what),
                        _ => failed_text("the flow raised"),
                    };
                }
            }
        });
    }
    let mut watch = settle::wait_for_capture(&mut reads, &clock, req.settle);
    // THE PIXEL EVIDENCE, ADDITIONAL AND NEVER A REPLACEMENT (`_verify`): the DOM and AX answer above is computed first and untouched; this can only ever turn a
    // `settled: true` into `false`, so a page the watch already refused is refused for the watch's own reason and nothing here can rescue it. ONLY THE FINAL
    // WATCH, and its own seconds (the pre-bounce watch's are added after). Opt-in as a whole: on a finished page a looping decoration has exactly a spinner's
    // signature, so the mechanism ships and the default does not move.
    let mut recurrence_found: Option<Value> = None;
    if req.recurrence && watch.settled == Some(true) {
        let found = recurrence::check_in_budget(b, page, req.settle, watch.watched);
        if found.get("state").and_then(Value::as_str) == Some("recurred") {
            watch.settled = Some(false);
            watch.why = found.get("reason").and_then(Value::as_str).map(str::to_string);
        }
        recurrence_found = Some(found);
    }
    if let Some(p) = &pre {
        watch.watched += p.watched;
    }
    // THE READINESS WAIT (P6-25), after the settle watch and before the capture, so a page that finishes rendering inside the wait is the page that is
    // photographed. It never changes `settled` upward: that was measured above and a met condition lifts nothing.
    let not_signed_in = facts.login.is_some_and(|l| l.get("state").and_then(Value::as_str) != Some("signed-in"));
    let not_opened = after_result.as_ref().is_some_and(|a| a.get("state").and_then(Value::as_str) != Some("opened"));
    let ready_value = ready.map(|(spec, timeout)| {
        if not_signed_in {
            return ready::skipped(spec, *timeout, "the sign-in did not succeed");
        }
        if not_opened {
            return ready::skipped(spec, *timeout, "the state the `--after` flow was to open was never reached");
        }
        let cap = facts.app.map_or(consts::READY_MAX_TIMEOUT, |(_, budget)| budget);
        let waited = ready::wait_within(spec, *timeout, cap, &clock, &mut |t| presence::read(b, page, spec, t));
        let Value::Dict(mut items) = waited.value() else { unreachable!("Waited::value is a mapping") };
        let mut rewatched = false;
        // THE WATCH ABOVE ENDED BEFORE THIS WAIT BEGAN. A wait that needed more than one poll saw the page change after the watch, so the `settled` we hold
        // describes a page from before it: watch once more, and let that only ever LOWER `settled` (true to false, never the other way).
        if waited.met && waited.polls > 1 && watch.settled == Some(true) {
            let (still, extra, why) = settle::rewatch_still(&mut reads, &clock, req.settle);
            rewatched = true;
            watch.watched += extra;
            if !still {
                watch.settled = Some(false);
                watch.why = why;
            }
        }
        items.push(("rewatched".to_string(), Value::Bool(rewatched)));
        Value::Dict(items)
    });
    // AN APP'S DOCUMENT IS HELD TO ITS ORIGIN here, before anything is captured, and again after the capture below
    if let Some(off) = facts.app.and_then(|(origin, _)| app::left_origin(b, page, origin, url)) {
        return Outcome::Result(off);
    }
    if let Some(j) = &req.judge {
        let ctx = graduation::Ctx::new(world.env, j.ledger.clone(), j.planted.clone(), j.root.clone());
        let opts = verify::Options {
            settle: req.settle,
            contrast_arms: j.contrast,
            a11y_arms: j.a11y,
            window: facts.window.unwrap_or((1280, 800)),
            blackhole: facts.blackhole,
            hosts: hosts.to_vec(),
            optional_requests: req.optional_requests.clone(),
            wide_by_design: req.wide_by_design,
            stay: req.stay,
        };
        let info = verify::Info { preflight: facts.preflight, window: facts.window, blackhole: facts.blackhole, widened: facts.widened, call_hosts: facts.call_hosts, local_hosts: facts.local_hosts, rule: facts.rule, on_capture: hooks.capture, recurrence: recurrence_found, login: facts.login.cloned(), after: after_result, landed_url };
        return match verify::shoot_result(&ctx, &j.planted, b, page, url, &opts, mark, watch.clone(), ready_value, pre, &info) {
            Ok(result) => {
                if let Some(off) = facts.app.and_then(|(origin, _)| app::left_origin(b, page, origin, url)) {
                    return Outcome::Result(off);
                }
                // `verify()`'s ONE CHOKE POINT on what leaves after a sign-in: the sign-in page's console, the final URL, `moved`, the network and the dialogs are strings the app under
                // test wrote, and the whole result is scrubbed of every credential value in play. A verdict is decided before this and never moved by it.
                let secrets = signin::secrets_for(act.secrets.clone(), world.platform, world.env, req.login.as_ref().map(|a| &a.login));
                let mut result = scrubbed(result, &secrets);
                facts.scrubbed.set(true);
                with_device(&mut result, b, facts.device);
                // THE FILM IS TAKEN AFTER THE VERDICT IS DECIDED, and that ordering is the whole safety argument for this feature (I-8): `shoot_result` has already
                // returned its answer by the time a single frame is streamed, so a film can neither feed an arm nor perturb one. It rides on its own key, and a film
                // that refuses (`refused:no-frames`: zero frames is never stillness) touches nothing else: iris unable to film is not a fact about the page.
                if let Some(seconds) = req.film_seconds {
                    let built = filmstrip::record(b, page, seconds);
                    if let (Some(sheet), Some(keep)) = (built.sheet.as_deref(), hooks.film) {
                        keep(sheet);
                    }
                    result::set(&mut result, "film", built.result);
                }
                // THE KEYBOARD WALK IS LAST, after the verdict and the film are decided: it presses keys into the page (focus handlers fire, a control scrolls into view), which is why it is a
                // flag, and it feeds no arm. A fresh `ActState`: this browser has had no earlier step, so nothing is held down.
                if req.keyboard {
                    result = keyboard::walk_the_keyboard(b, page, &mut crate::act::real::ActState::default(), result);
                }
                Outcome::Result(result)
            }
            Err(e) => failed(&e),
        };
    }
    let (kept, dropped) = b.evidence();
    let events: Vec<&iris_cdp::log::EventData> = kept.iter().map(AsRef::as_ref).collect();
    let console = console::render(&console::collect_events(&events, Some(url)));
    let network = netwatch::collect(&events, dropped, url, consts::NETWORK_DEFAULT_POLICY, &[], hosts, &[]);
    Outcome::Reached(Reached { url: url.to_string(), watch, console, network, ready: ready_value })
}

/// What the run knows that the whole result reports (`verify::Info`, borrowed).
struct Facts<'a> {
    preflight: &'a Preflight,
    window: Option<(i64, i64)>,
    blackhole: bool,
    widened: &'a [String],
    call_hosts: &'a [String],
    local_hosts: &'a [String],
    rule: Option<&'a str>,
    /// The `device` block of a run asked for one (it read back): rides on every answer `verify` returns, as `dict(res, device=dev)`.
    device: Option<&'a Value>,
    /// D-14: the leaf check of a pinned run, applied to every load of the route.
    check: Option<&'a Check>,
    /// The sign-in's result when the run asked for one (`signin_result`): a bounce hop that produces no document still carries it.
    login: Option<&'a Value>,
    /// Set by the one exit that scrubs its own result before it attaches the film and the keyboard reading ([`through_the_door`] does not scrub that result twice).
    scrubbed: &'a std::cell::Cell<bool>,
    /// P8-41: a `prove` run, where the frozen `_verify` RAISES a `BrowserError` that `_run_browser` would word as `browser failed during capture`. The cell takes the raw text of the
    /// raise (what `str(exc)` is), so `cmd_prove` can say `the browser failed after N fault(s): <text>`; the result `watched` returns for it is then not used. `None` for every other run.
    fail_raw: Option<&'a std::cell::RefCell<Option<String>>>,
    /// P8-48c stage 3: a `prove`, `sweep` run, where a pinned run's bounce hop that came under a certificate the pin did not sign ENDS THE WHOLE RUN (`Stop::Sandbox`), not one verdict. The cell takes
    /// the sentence of the refusal; the `refused:sandbox` result `watched` returns for it is then not used. `None` for every other run.
    pin_raw: Option<&'a std::cell::RefCell<Option<String>>>,
    /// An app run's origin and readiness budget: the document is held to the origin around the capture, and `ready` may take the app's own budget.
    app: Option<(&'a str, f64)>,
}

/// `Page.navigate` as a run makes it: with the leaf check of a pinned run when there is one (the document's certificate is read as it commits), and the plain
/// navigation otherwise. The second answer is the refusal sentence of a pinned run whose document came under a certificate that is not the pin's.
fn navigate_pinned(b: &Browser, page: &iris_cdp::Page, url: &str, check: Option<&Check>) -> (Result<iris_cdp::Navigated, CdpError>, Option<String>) {
    match check {
        Some(c) => c.navigate(b, page, url, Deadline::after(NAVIGATE_BUDGET)),
        None => (b.navigate(page, url, Deadline::after(NAVIGATE_BUDGET)), None),
    }
}

/// `refused:sandbox` (D-14): the answer of a pinned run that was not made, or whose document was not the sandbox's. Nothing of the page is judged.
#[allow(clippy::too_many_arguments)]
fn sandbox_refused(url: &str, pf: &Preflight, window: Option<(i64, i64)>, rule: Option<&str>, widened: &[String], call_hosts: &[String], blackhole: bool, local_hosts: &[String], why: &str) -> Value {
    result::unverified(&Unverified {
        preflight: Some(pf),
        window,
        resolver_rule: rule,
        call_allow_hosts: widened,
        arm: Some("refused:sandbox"),
        ..Unverified::new(url, &result::say_widened(&format!("sandbox profile refused: {why}"), call_hosts, blackhole, local_hosts), blackhole)
    })
}

/// `if dev is not None: res = dict(res, device=dev)`: the block the browser kept (a reader that refused under the device wrote its `checks_skipped` into it).
fn with_device(result: &mut Value, b: &Browser, device: Option<&Value>) {
    if let Some(dev) = device {
        let kept = b.emulated().device_record.clone();
        result::set(result, "device", kept.unwrap_or_else(|| dev.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_load_timeout_reason_carries_the_in_flight_clause_the_pythons_stall_note_adds() {
        let bare = CdpError::NotReady { last_state: "interactive".into(), waited: Duration::from_secs(30), stalled: String::new() };
        assert_eq!(failure_text(&bare, Duration::from_secs_f64(30.0)), "page did not reach readyState 'complete' within 30.0s");
        let stalled = CdpError::NotReady {
            last_state: "interactive".into(),
            waited: Duration::from_secs(30),
            stalled: "; 1 request(s) were still in flight when iris gave up, from 127.0.0.1:9 (first: http://127.0.0.1:9/slow.png)".into(),
        };
        assert_eq!(
            failure_text(&stalled, Duration::from_secs_f64(30.0)),
            "page did not reach readyState 'complete' within 30.0s; 1 request(s) were still in flight when iris gave up, from 127.0.0.1:9 (first: http://127.0.0.1:9/slow.png)"
        );
    }

    const CANARY: &str = "canary-pw-9Zq!x<&>";

    /// Every spelling a page can give a secret: raw, percent-encoded, JSON-escaped, HTML-escaped.
    fn forms_of(secret: &str) -> Vec<String> {
        let pct: String = secret.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
        let html = secret.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
        vec![secret.to_string(), pct, secret.replace('\\', "\\\\").replace('"', "\\\""), html]
    }

    fn canary_in_every_field(what: &str) -> String {
        forms_of(CANARY).join(" | ") + " " + what
    }

    /// F2 (security audit of P8-39): the exits of a verify after a credential was typed that are NOT the judged one. The frozen `verify()` scrubs EVERY return of `_verify`; here the run
    /// is a parameter, a credential is in the browser's memory of what was typed, and each exit shape the run has (a browser failure after the capture, a raise, a refusal by the pin, a
    /// bounce hop that produced no document and carries the sign-in's result) says the canary in every form it can. None leaves with it.
    #[test]
    fn every_exit_of_the_run_after_a_credential_was_typed_leaves_through_the_scrub() {
        let env: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let world = World { env: &env, chrome_override: None, platform: Platform::Linux, target: iris_browser::pin::Target::current(), discovery: iris_browser::discover::Mode::PythonParity, scheme_env: None };
        let req = Request { url: "https://app.test/".to_string(), ..Request::default() };
        let pf = Preflight { ok: true, status: Some(200), reason: None, host: Some("app.test".to_string()), port: Some(443), via: None, skipped_for_scheme: None };
        type Exit = Box<dyn Fn() -> Outcome>;
        let exits: Vec<(&str, Exit)> = vec![
            ("browser failed during capture", Box::new(|| Outcome::Result(result::unverified(&Unverified::new("https://app.test/", &canary_in_every_field("browser failed during capture"), true))))),
            ("this run raised", Box::new(|| Outcome::Result(result::unverified(&Unverified::new("https://app.test/", &format!("this run raised ValueError: {}", canary_in_every_field("")), true))))),
            ("refused by the pin", {
                let pf = pf.clone();
                Box::new(move || Outcome::Result(sandbox_refused("https://app.test/", &pf, None, None, &[], &[], true, &[], &canary_in_every_field("the certificate"))))
            }),
            (
                "a bounce hop with no document, carrying the sign-in's result",
                Box::new(|| {
                    let mut none = result::unverified(&Unverified::new("https://app.test/", "no document", true));
                    result::set(&mut none, "login", Value::Dict(vec![("state".to_string(), s("failed")), ("reason".to_string(), Value::Str(canary_in_every_field("the sign-in page said")))]));
                    result::set(&mut none, "final_url", Value::Str(format!("https://app.test/?p={}", forms_of(CANARY)[1])));
                    Outcome::Result(none)
                }),
            ),
        ];
        for (name, exit) in &exits {
            let out = run_through_the_door(&req, &world, |act, _| {
                // the credential typed during the sign-in, as `remember_secret` keeps it
                act.secrets.push(CANARY.to_string());
                exit()
            });
            let Outcome::Result(v) = out else { panic!("{name}: a result was expected") };
            let text = format!("{v:?}");
            let json = iris_state::json::dumps_indent2(&v);
            for form in forms_of(CANARY) {
                assert!(!text.contains(&form) && !json.contains(&form), "{name}: the canary leaves in the form {form:?}: {json}");
            }
            assert!(json.contains("[redacted]"), "{name}: the scrub leaves its mark, so the absence is a scrub and not a result that never held the canary: {json}");
        }
    }

    /// The success path scrubs its own result before it attaches the film and the keyboard reading, and is not scrubbed a second time: a result marked as already through the door is
    /// returned as it is.
    #[test]
    fn a_result_the_run_already_scrubbed_is_not_scrubbed_twice() {
        let env: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let world = World { env: &env, chrome_override: None, platform: Platform::Linux, target: iris_browser::pin::Target::current(), discovery: iris_browser::discover::Mode::PythonParity, scheme_env: None };
        let req = Request::default();
        let out = run_through_the_door(&req, &world, |act, scrubbed| {
            act.secrets.push("abcdefgh".to_string());
            scrubbed.set(true);
            Outcome::Result(Value::Dict(vec![("keyboard".to_string(), Value::Str("a control labelled abcdefgh".to_string()))]))
        });
        let Outcome::Result(v) = out else { panic!("a result") };
        assert_eq!(v.get("keyboard").and_then(Value::as_str), Some("a control labelled abcdefgh"), "attached after the run's own scrub, as the frozen CLI's `_walk_the_keyboard` is (audit F3, equal to the Python)");
    }

    /// A run with no credential in play is returned as it is: nothing to scrub is not a result that is rewritten.
    #[test]
    fn a_run_that_typed_no_credential_returns_its_result_unchanged() {
        let env: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let world = World { env: &env, chrome_override: None, platform: Platform::Linux, target: iris_browser::pin::Target::current(), discovery: iris_browser::discover::Mode::PythonParity, scheme_env: None };
        let req = Request::default();
        let want = Value::Dict(vec![("reason".to_string(), Value::Str("a plain page".to_string()))]);
        let out = run_through_the_door(&req, &world, |_, _| Outcome::Result(want.clone()));
        assert!(matches!(out, Outcome::Result(v) if v == want));
    }

    #[test]
    fn the_window_is_read_as_the_python_reads_it() {
        assert_eq!(parse_window("390x844"), Ok((390, 844)));
        assert_eq!(parse_window("390X844"), Ok((390, 844)));
        assert_eq!(parse_window(" 7 x 8 "), Ok((7, 8)));
        assert_eq!(parse_window("1_0x2"), Ok((10, 2)));
        assert_eq!(parse_window("garbage"), Err("window must look like WIDTHxHEIGHT, got 'garbage'".to_string()));
        assert_eq!(parse_window("1280x800x2"), Err("window must look like WIDTHxHEIGHT, got '1280x800x2'".to_string()));
        assert_eq!(parse_window("1.5x2"), Err("window must be two integers, got '1.5x2'".to_string()));
        assert_eq!(parse_window("0x0"), Err("window dimensions must be positive, got '0x0'".to_string()));
        assert_eq!(parse_window("-1x5"), Err("window dimensions must be positive, got '-1x5'".to_string()));
        assert_eq!(parse_window(""), Err("window must look like WIDTHxHEIGHT, got ''".to_string()));
    }

    #[test]
    fn the_widths_are_read_as_the_python_reads_them() {
        assert_eq!(parse_widths("390,768,1440"), Ok(vec![390, 768, 1440]));
        assert_eq!(parse_widths(" 390 , ,390,1_0 "), Ok(vec![390, 10]), "stripped, de-duplicated in order, an empty part skipped");
        assert_eq!(parse_widths(""), Err("widths must be one or more numbers, got ''".to_string()));
        assert_eq!(parse_widths(" , "), Err("widths must be one or more numbers, got ' , '".to_string()));
        assert_eq!(parse_widths("390,wide"), Err("widths must be whole numbers, got 'wide'".to_string()));
        assert_eq!(parse_widths("390.5"), Err("widths must be whole numbers, got '390.5'".to_string()));
        assert_eq!(parse_widths("0"), Err("width 0 is not a viewport anybody uses".to_string()));
        assert_eq!(parse_widths("10001"), Err("width 10001 is not a viewport anybody uses".to_string()));
        assert_eq!(parse_widths("-5"), Err("width -5 is not a viewport anybody uses".to_string()));
        assert_eq!(parse_widths("99999999999999999999999"), Err("width 99999999999999999999999 is not a viewport anybody uses".to_string()), "exact where an i64 would saturate");
    }

    #[test]
    #[cfg(unix)]
    fn a_url_on_a_remote_profiles_host_in_any_spelling_is_a_sandbox_origin_or_a_refusal_and_no_other_url_is() {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        // a world with ONE guarded remote profile file and no `sandboxes.json`: every sandbox-shaped url on its host is refused, never dialled. (With no profile there is no
        // remote host at all: iris ships none.)
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let config = std::env::temp_dir().join(format!("iris-oneshot-pin-{}-{n:08x}", std::process::id()));
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(config.join("iris/profiles")).unwrap();
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(config.join("iris/profiles/remote-demo.json")).unwrap();
        std::io::Write::write_all(
            &mut f,
            br#"{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/app/"], "scheme": "https", "host": "remote-demo.example.test", "remote": true}"#,
        )
        .unwrap();
        struct Cfg(PathBuf);
        impl Env for Cfg {
            fn get(&self, key: &str) -> Option<String> {
                match key {
                    "HOME" | "XDG_CONFIG_HOME" => Some(self.0.to_string_lossy().into_owned()),
                    _ => None,
                }
            }
        }
        let env = Cfg(config.clone());
        let in_config = |url: &str| pin_of_url(url, &env, Platform::Linux);
        for u in ["https://remote-demo.example.test:8443/", "http://REMOTE-DEMO:8443/x", "https://remote-demo.test:8443/", "view-source:https://remote-demo.:8443/"] {
            assert!(in_config(u).is_err(), "{u}");
        }
        for u in ["http://localhost:3000/", "http://example.com/", "http://remote-demo2.example:8443/", "https://remote-demo.example.test/app/"] {
            assert_eq!(in_config(u), Ok(None), "{u}");
        }
        // and with no profile file there is no remote host: nothing is refused for its name
        let empty = Cfg(std::env::temp_dir().join("iris-no-such-config-dir-for-the-oneshot-test"));
        assert_eq!(pin_of_url("https://remote-demo.example.test:8443/", &empty, Platform::Linux), Ok(None));
        let _ = std::fs::remove_dir_all(&config);
    }

    #[test]
    fn a_cdp_timeout_is_worded_as_the_python_words_it() {
        let e = CdpError::Timeout { what: "Page.getFrameTree (id=10)".to_string(), waited: Duration::from_millis(30_004), malformed: 0, missed: 0 };
        assert_eq!(failure_text(&e, NAVIGATE_BUDGET), "CDP timeout after 30.0s waiting for id=10");
        let e = CdpError::Timeout { what: "Runtime.evaluate (id=11)".to_string(), waited: Duration::from_millis(29_612), malformed: 0, missed: 0 };
        assert_eq!(failure_text(&e, NAVIGATE_BUDGET), "CDP timeout after 29.6s waiting for id=11", "the time the call was given, not the budget");
    }

    #[test]
    fn a_no_document_reason_names_which_of_the_three_facts_it_is() {
        assert!(no_document_reason("http://h/f.pdf", "download", Some("net::ERR_ABORTED")).starts_with("Chrome turned the navigation to http://h/f.pdf into a download (net::ERR_ABORTED)"));
        assert!(no_document_reason("http://h/x", "no-content", Some("net::ERR_ABORTED")).starts_with("Chrome loaded no document from http://h/x"));
        assert!(no_document_reason("http://h/x", "cancelled", Some("net::ERR_ABORTED")).contains("no loader id"));
    }
}
