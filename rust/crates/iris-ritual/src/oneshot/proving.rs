//! `iris prove`'s browser (P8-41): ONE browser for a whole run, and the ritual driven on it again and again (`cli.cmd_prove`'s `run()` over `ritual.verify`).
//!
//! `prove` is not a verb that launches a cold browser per look, as `shoot` and `verify` do: it launches ONE (`with browser.Browser(...) as b`), loads the clean page
//! for the baseline, and then arms a fault at the BROWSER level (`Page.addScriptToEvaluateOnNewDocument`, `Network.setBlockedURLs`, both of which persist across
//! navigations), runs the ordinary ritual untouched and removes the fault. Nothing about the verdict path is special-cased for proving, which is the only way the
//! result says anything about the real one: [`Proving::run`] is the SAME ritual as [`super::run_prepared`]'s (the preflight, the arm, the navigation, the sign-in,
//! the watch and the judge), asked of an already-started browser.
//!
//! **What differs from a one-shot, each said by the frozen Python:**
//!
//! * the PREFLIGHT is `_verify`'s own and runs for every look (a target that stops answering after the baseline reads `unreachable`, and `judge_fault` files that as
//!   `blind`); no browser is spared for it. A one-shot preflights before it launches;
//! * the tab goes to `about:blank` FIRST, every time: a same-document navigation (a hash route) never runs `addScriptToEvaluateOnNewDocument` and makes no request
//!   for `setBlockedURLs` to block, which made every fault read dead on every hash route;
//! * a browser that already signed in is not asked to sign in again (`login_established`): the sign-in's negative control refuses a replay whose terminal check
//!   already passes, which filed every fault run on a login profile as `unverified`;
//! * what a one-shot words as `browser failed during capture: ...` is here the RAISE of a `BrowserError` (`cmd_prove` words it `the browser failed after N fault(s)`),
//!   so [`Proving::run`] answers `Err(text)` for it and never a verdict;
//! * the credential memory of the browser (`b._iris_typed_secrets`) lives as long as the browser, so every result of every look is scrubbed of it.
//!
//! **A sandbox pin is here (P8-48c stage 3, D-14, D-21a):** a run whose plan names a sandbox (`<remote>@<name>`, or a url on the remote host's name that `sandboxes.json` claims) takes the private
//! certificate store and the leaf check at its ONE launch ([`start_browser`], `sandbox_pin::arm`), and EVERY document the run loads on the sandbox's origin goes through [`Check`]: the
//! first load of every look, the sign-in page, the reload after a sign-in, and every hop of a `--bounce`. A document under a certificate the pin did not sign is [`Stop::Sandbox`], which ends
//! the whole run as `refused:sandbox` (never a verdict, never a row, never a retry on another look): a sweep does not go on to its next route. `learn`'s film is the one load that cannot block
//! (it navigates from inside the camera), so its commit is read by `Check::begin_navigation` and its document is held to the same loader when the film ends ([`Learning::check`]).

use std::cell::{Cell, RefCell};

use super::*;

/// Why a prove browser was not opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// `browser.SlotsRefused` (`refused:busy`, `refused:slots-unavailable`, the armed test clock): nothing was started. `state` is the exception's own and `reason` is `str(exc)`.
    Refused { state: String, reason: String },
    /// Any other `BrowserError` of the start or the attach: `str(exc)`.
    Failed(String),
}

/// Why one look of a proving browser ended without a verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// A `BrowserError` the frozen `_verify` raises: its `str(exc)`, with every credential value in play taken out.
    Browser(String),
    /// D-14: a document came under a certificate the pin did not sign, or the leaf check could not read it: the sentence of the `refused:sandbox` answer. Nothing of that page was judged
    /// and the run does not go on.
    Sandbox(String),
}

/// One browser, one session, and what a run of `prove` carries from look to look.
pub struct Proving {
    live: Live,
    page: Page,
    /// D-14: the leaf check of a pinned run (a sandbox target), `None` for every other run. Every document this browser loads from the sandbox's origin goes through it.
    check: Option<Check>,
    /// The browser's memory of what was typed (`b._iris_typed_secrets`): kept for the life of the browser, as the Python keeps it.
    act: ActState,
    req: Request,
    prepared: Prepared,
    plan: plan::Plan,
    local_hosts: Vec<String>,
    widened: Vec<String>,
    sandboxes_file: String,
    /// `established["yes"]`: a sign-in succeeded in THIS browser.
    established: bool,
}

impl Proving {
    #[must_use]
    pub fn browser(&self) -> &Browser {
        &self.live.browser
    }

    #[must_use]
    pub fn page(&self) -> &Page {
        &self.page
    }

    /// The url this run proves.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.req.url
    }
}

/// Start the one browser: the plan (`preflight.plan`: the resolver rule and the effective host list, built ONCE), then `Browser.start` (the armed test clock first, the
/// existence check, a slot of the box-wide pool, the contained profile directory, the spawn) and `attach`.
///
/// # Errors
/// [`OpenError`].
pub fn open(req: &Request, world: &World<'_>, prepared: &Prepared) -> Result<Proving, OpenError> {
    let url = req.url.as_str();
    let exe = prepared.exe.as_path();
    let config = dirs::config_dir(world.platform, world.env).unwrap_or_default();
    let sandboxes_file = iris_os::path::separated(&config, "sandboxes.json");
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    let entries: Vec<Served> = plan::entries_for(&table, req.named_profile.as_deref());
    let local_hosts = plan::local_allow_hosts_for_url(url, &entries);
    // The plan is made ONCE, before the browser: the flag Chrome gets and the rule every verdict reports are one value
    let plan = sandbox::plan_run(url, true, &prepared.call_hosts, req.allow_internal_hosts, &entries, prepared.pin.as_ref(), &sandboxes_file).map_err(OpenError::Failed)?;
    // D-14: the reach a pin may not widen is judged AGAIN at the launch, from the plan the browser is given (`prepare_prove` and `prepare_sweep` judged it first, from the sandbox the front
    // resolved): a plan that names a sandbox the caller did not hand over, or an allow-host that slipped past, is refused here and nothing is launched
    if let Some(why) = plan.pin.as_ref().and_then(|sbx| crate::sandbox_pin::policy(sbx, true, &prepared.call_hosts)) {
        return Err(OpenError::Refused { state: "refused:sandbox".to_string(), reason: format!("refused:sandbox: sandbox profile refused: {why}") });
    }
    let widened = hostlist::merge(&[prepared.call_hosts.as_slice(), local_hosts.as_slice()]);

    let (live, page, check) = start_browser(exe, world, prepared.window, prepared.dpr, &plan)?;
    Ok(Proving { live, page, check, act: ActState::default(), req: req.clone(), prepared: prepared.clone(), plan, local_hosts, widened, sandboxes_file, established: false })
}

/// `iris learn`'s browser (P8-43): `with browser.Browser(shell, ud, dpr=1, extra_args=preflight.resolver_args(url)) as b`. One page, no sign-in, no verdict: the crawl and the samples
/// navigate it themselves. Dropping it is the teardown (the browser, then its slot, then its profile directory).
pub struct Learning {
    live: Live,
    page: Page,
    /// D-14: the leaf check of a pinned run (a sandbox url), `None` for every other run: the crawl, every sample's film and the budget check read the certificate of each document they load.
    check: Option<Check>,
}

impl Learning {
    /// The pin's leaf check, when this run learns a sandbox.
    #[must_use]
    pub fn check(&self) -> Option<&Check> {
        self.check.as_ref()
    }

    #[must_use]
    pub fn browser(&self) -> &Browser {
        &self.live.browser
    }

    #[must_use]
    pub fn page(&self) -> &Page {
        &self.page
    }
}

/// Start the browser a `learn` crawl and its samples run in. The plan is `preflight.resolver_args(url)`: the blackhole for everything but the app's own origin (and the
/// hosts a profile FILE on that origin allows), with no per-call widening, because `learn` has no `--allow-host`.
///
/// `pin` is the sandbox the front resolved for the url (`None` for any other target). A learn run has no `--allow-host`, so the one thing the policy of a pin can refuse here is a plan whose
/// sandbox the caller did not hand over.
///
/// # Errors
/// [`OpenError`]. A pin whose store could not be built is `refused:sandbox` with nothing launched.
pub fn open_for_learn(url: &str, world: &World<'_>, exe: &Path, pin: Option<&Sandbox>) -> Result<Learning, OpenError> {
    let config = dirs::config_dir(world.platform, world.env).unwrap_or_default();
    let sandboxes_file = iris_os::path::separated(&config, "sandboxes.json");
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    let entries: Vec<Served> = plan::entries_for(&table, None);
    let plan = sandbox::plan_run(url, true, &[], false, &entries, pin, &sandboxes_file).map_err(OpenError::Failed)?;
    if let Some(why) = plan.pin.as_ref().and_then(|sbx| crate::sandbox_pin::policy(sbx, true, &[])) {
        return Err(OpenError::Refused { state: "refused:sandbox".to_string(), reason: format!("refused:sandbox: sandbox profile refused: {why}") });
    }
    let (live, page, check) = start_browser(exe, world, None, 1, &plan)?;
    Ok(Learning { live, page, check })
}

/// `iris record`'s browser (P8-44): `Browser(exe, ud, window=(width, height), extra_args=extra)`, `start()` and `attach()`, the profile directory made by this process and removed with it.
/// One page, no navigation: the take navigates it itself (`begin_navigation`), after its camera is rolling. Dropping it is the teardown (the browser, then its slot, then its profile directory).
pub struct Recording {
    live: Live,
    page: Page,
    /// D-14: the leaf check of a pinned run (a take of a sandbox), `None` for every other run. Every document the take loads from the sandbox's origin goes through it.
    check: Option<Check>,
}

impl Recording {
    #[must_use]
    pub fn browser(&self) -> &Browser {
        &self.live.browser
    }

    #[must_use]
    pub fn page(&self) -> &Page {
        &self.page
    }

    /// The pin's leaf check, when this take runs against a sandbox: [`Check::navigate`] reads the certificate the browser used for the document as it commits.
    #[must_use]
    pub fn check(&self) -> Option<&Check> {
        self.check.as_ref()
    }

    /// The contained profile directory this take runs in (for a test that counts what a take leaves behind).
    #[must_use]
    pub fn profile_dir(&self) -> PathBuf {
        self.live.profile.path().to_path_buf()
    }

    /// `b.close()` of the take's own `finally`: ended here, so the state is `closed`.
    #[must_use]
    pub fn close(self) -> &'static str {
        drop(self);
        "closed"
    }
}

/// Start the browser a take runs in at the screenplay's own window. `extra_args` is the resolver rule `preflight.plan` built.
///
/// # Errors
/// [`OpenError`].
pub fn open_for_record(world: &World<'_>, exe: &Path, window: (i64, i64), extra_args: Vec<String>) -> Result<Recording, OpenError> {
    open_for_record_planned(world, exe, window, &plan::Plan { args: extra_args, rule: None, effective: vec![], pin: None })
}

/// [`open_for_record`] from the run's plan: the flags AND the pin (D-14). A take of a sandbox arms the private certificate store and the leaf check here, before the browser spawns, as every
/// launch in this crate does (`tests/sandbox_pin_launches.rs`).
///
/// # Errors
/// [`OpenError`]; a pin whose store could not be built is `refused:sandbox`.
pub fn open_for_record_planned(world: &World<'_>, exe: &Path, window: (i64, i64), plan: &plan::Plan) -> Result<Recording, OpenError> {
    let (live, page, check) = start_browser(exe, world, Some(window), 1, plan)?;
    Ok(Recording { live, page, check })
}

/// `Browser.start` and `attach()`: the armed test clock refuses FIRST (C-30), then the existence check, then a slot of the box-wide pool, the contained profile directory, the
/// spawn, the page, downloads denied and targets discovered (both best effort, as the Python's). Shared by `prove`, `sweep` and `learn`: one launch, three callers.
fn start_browser(exe: &Path, world: &World<'_>, window: Option<(i64, i64)>, dpr: u32, plan: &plan::Plan) -> Result<(Live, Page, Option<Check>), OpenError> {
    // `Browser.start`: the armed test clock refuses FIRST (C-30), then the existence check, then the slot
    if testclock::arm(world.env).is_some() {
        return Err(OpenError::Refused { state: testclock::REFUSED.to_string(), reason: testclock::refusal("start a browser") });
    }
    if !exe.exists() {
        return Err(OpenError::Failed(format!("chrome-headless-shell not found at {}", exe.display())));
    }
    let slot = if slots::disabled(&SlotEnv(world.env)) {
        None
    } else {
        let sessions = dirs::sessions_file(world.platform, world.env).map_err(|e| OpenError::Refused {
            state: "refused:slots-unavailable".to_string(),
            reason: format!("refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: no state location ({e:?}). {SLOTS_FIX}"),
        })?;
        let dir = slots::slot_dir(Path::new(&sessions));
        let (k, _) = slots::slot_count(&SlotEnv(world.env), slots::default_slots());
        let (wait, _) = slots::slot_wait(&SlotEnv(world.env));
        match slots::acquire(&dir, k, Duration::from_secs_f64(wait)) {
            Ok(slot) => Some(slot),
            Err(NoSlot::Busy { slots: n, waited, holders }) => return Err(OpenError::Refused { state: "refused:busy".to_string(), reason: busy_value(n, waited, wait, &holders).1 }),
            Err(NoSlot::Unavailable { reason, .. }) => {
                let cause = text::printable(&reason, None).into_string();
                return Err(OpenError::Refused {
                    state: "refused:slots-unavailable".to_string(),
                    reason: format!("refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: {cause}. {SLOTS_FIX}"),
                });
            }
        }
    };
    let tmp = dirs::temp_dir(world.env).map(PathBuf::from).map_err(|e| OpenError::Failed(format!("no usable temporary directory ({e:?})")))?;
    let profile = ProfileDir::create(&tmp).map_err(|e| OpenError::Failed(format!("could not make a profile directory in {}: {e}", tmp.display())))?;
    world.recheck(exe).map_err(|why| OpenError::Refused { state: "refused:no-browser".to_string(), reason: why })?;
    let mut opts = LaunchOptions::new(exe.to_path_buf(), profile.path());
    // a prove run has no window of its own (the browser's 1280 x 800); a sweep under `--device` is launched at the device's
    let (w, h) = window.map_or((1280_u32, 800_u32), |(w, h)| (u32::try_from(w).unwrap_or(1280), u32::try_from(h).unwrap_or(800)));
    opts.window = (w, h);
    opts.dpr = i64::from(dpr.max(1));
    opts.extra_args = plan.args.clone();
    opts.dialogs = DialogPolicy::Dismiss;
    // D-14: a sandbox target takes the private certificate store and the leaf check before the browser spawns (prove, sweep, learn and record: the ONE launch of the four)
    let check = crate::sandbox_pin::arm(profile.path(), plan.pin.as_ref(), &mut opts).map_err(|why| OpenError::Refused { state: "refused:sandbox".to_string(), reason: format!("refused:sandbox: sandbox profile refused: {why}; no browser was started") })?;
    let args = opts.args().map_err(|e| OpenError::Failed(e.to_string()))?;
    let browser = Browser::open_pipe_env(exe, args, &opts.env, DialogPolicy::Dismiss, false).map_err(|e| OpenError::Failed(format!("failed to start {}: {e}", exe.display())))?;
    let live = Live { browser, slot, profile };
    {
        let mut st = live.browser.emulated();
        st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
        st.dpr = Some(opts.dpr as f64);
    }
    // `attach()`: the page, downloads denied and targets discovered (both best effort, as the Python's)
    let page = live.browser.attach_page(Deadline::after(ATTACH_BUDGET)).map_err(|e| OpenError::Failed(failure_text(&e, ATTACH_BUDGET)))?;
    if let Some(c) = &check {
        c.arm_network(&live.browser, &page).map_err(|e| OpenError::Failed(failure_text(&e, ATTACH_BUDGET)))?;
    }
    let _ = live.browser.call(None, "Browser.setDownloadBehavior", iris_cdp::codec::dict(vec![("behavior", s("deny")), ("eventsEnabled", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
    let _ = live.browser.call(None, "Target.setDiscoverTargets", iris_cdp::codec::dict(vec![("discover", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
    Ok((live, page, check))
}

/// One look of a sweep (`cli.cmd_sweep`'s `ritual.verify(url, b, ...)` on the one browser): everything that differs from route to route, state to state.
pub struct Look<'a> {
    pub url: &'a str,
    /// `bounce_route=is_canvas_route(prof, route)`.
    pub bounce: bool,
    pub settle: Option<f64>,
    /// A state's recorded flow (`after=st.flow`), `None` for a plain route.
    pub after: Option<&'a str>,
    /// `ready=prof.ready_for(route)` with the profile's `ready_timeout`.
    pub ready: Option<(ready::Spec, Option<f64>)>,
    /// `on_capture`: called once with the PNG that was judged, when there is one.
    pub capture: Option<&'a dyn Fn(&[u8])>,
}

impl Proving {
    /// `cmd_prove`'s `run(with_ready)`: the tab away first, then `ritual.verify` on this browser. `with_ready` carries the profile's readiness condition for the BASELINE only: a fault
    /// is meant to break the page, and a broken page loses its ready element (`unverified:not-ready` outranks the arm being proven, so every fault would read `outranked`).
    ///
    /// `Ok` is a verdict (any verdict: a verdict that is not a pass is a finding, never an error). `Err` is a [`Stop`]: the text of a `BrowserError` the frozen `_verify` RAISES (the browser
    /// did not answer, so nothing can be said about the page), or the sentence of a pinned run whose document came under a certificate the pin did not sign (D-14: nothing was judged and
    /// the run does not go on).
    ///
    /// # Errors
    /// The [`Stop`], with every credential value in play taken out of its text.
    pub fn run(&mut self, world: &World<'_>, with_ready: bool) -> Result<Value, Stop> {
        self.drive(world, with_ready, true, &Hooks::default())
    }

    /// One look of a SWEEP: `ritual.verify(url, b, ...)` on this browser as `cmd_sweep` calls it. The tab is NOT sent away first (a sweep navigates from one route to the next, as the
    /// frozen Python does; only `prove` goes to `about:blank` between looks), and each look carries its own route, flow and readiness condition.
    ///
    /// # Errors
    /// As [`Proving::run`].
    pub fn look(&mut self, world: &World<'_>, look: &Look<'_>) -> Result<Value, Stop> {
        self.req.url = look.url.to_string();
        self.req.bounce = look.bounce;
        self.req.settle = look.settle;
        self.req.after = look.after.map(str::to_string);
        self.prepared.ready = look.ready.clone();
        self.drive(world, true, false, &Hooks { capture: look.capture, ..Hooks::default() })
    }

    fn drive(&mut self, world: &World<'_>, with_ready: bool, away_first: bool, hooks: &Hooks<'_>) -> Result<Value, Stop> {
        let scrubbed = Cell::new(false);
        let raw: RefCell<Option<String>> = RefCell::new(None);
        let pinned: RefCell<Option<String>> = RefCell::new(None);
        let outcome = self.verify(world, with_ready, away_first, hooks, &scrubbed, &raw, &pinned);
        let secrets = signin::secrets_for(self.act.secrets.clone(), world.platform, world.env, self.req.login.as_ref().map(|a| &a.login));
        let cleaned = |stop: Stop| match stop {
            Stop::Browser(text) => Stop::Browser(clean(&text, &secrets)),
            Stop::Sandbox(text) => Stop::Sandbox(clean(&text, &secrets)),
        };
        // a refusal by the pin outranks everything else the run found: a bounce hop that came under another certificate returned a verdict-shaped answer, and none of it is a result
        if let Some(why) = pinned.borrow().clone() {
            return Err(cleaned(Stop::Sandbox(why)));
        }
        match outcome {
            Err(stop) => Err(cleaned(stop)),
            Ok(_) if raw.borrow().is_some() => Err(cleaned(Stop::Browser(raw.borrow().clone().unwrap_or_default()))),
            // `verify()`'s one choke point: every string of every result of the browser loses every credential value in play
            Ok(out) => match through_the_door(out, scrubbed.get(), &self.act.secrets, self.req.login.as_ref().map(|a| &a.login), world) {
                Outcome::Result(v) => {
                    if v.get("login").and_then(|l| l.get("state")).and_then(Value::as_str) == Some("signed-in") {
                        // ONE BROWSER IS ONE SESSION: replaying the flow makes the sign-in's negative control refuse, because its terminal check ALREADY passes
                        self.established = true;
                    }
                    Ok(v)
                }
                Outcome::Reached(_) => Err(Stop::Browser("the page was reached and judged by nothing".to_string())),
            },
        }
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn verify(&mut self, world: &World<'_>, with_ready: bool, away_first: bool, hooks: &Hooks<'_>, scrubbed: &Cell<bool>, raw: &RefCell<Option<String>>, pinned: &RefCell<Option<String>>) -> Result<Outcome, Stop> {
        let Proving { live, page, check, act, req, prepared, plan, local_hosts, widened, sandboxes_file, established } = self;
        let b = &live.browser;
        let url = req.url.as_str();
        let call_hosts = prepared.call_hosts.as_slice();
        // AWAY FIRST, EVERY TIME (a prove run: a fault is armed between the looks and a same-document navigation would never meet it); a sweep goes route to route
        if away_first {
            if let Err(e) = b.navigate(page, "about:blank", Deadline::after(NAVIGATE_BUDGET)) {
                return Err(Stop::Browser(failure_text(&e, NAVIGATE_BUDGET)));
            }
        }
        // THE PREFLIGHT is `_verify`'s own: asked once, for this look. A pinned run asks the sandbox's own address and trusts its own `ca_file` (the run's sandbox answers for its own origin)
        let pf = sandbox::preflight(url, preflight::TIMEOUT, plan.pin.as_ref().or(prepared.pin.as_ref()), sandboxes_file).map_err(|e| Stop::Browser(format!("ValueError: {}", e.0)))?;
        if !pf.ok {
            if let Some(v) = result::preflight_failed(url, &pf, None, true, plan.rule.as_deref(), call_hosts, local_hosts) {
                return Ok(Outcome::Result(v));
            }
        }
        let mark = arm_watch(b, page, act).map_err(|e| Stop::Browser(failure_text(&e, ATTACH_BUDGET)))?;
        // D-14: the document's certificate is read as it commits, before anything of the page is read; a mismatch ends the whole run
        match navigate_pinned(b, page, url, check.as_ref()) {
            (_, Some(why)) => return Err(Stop::Sandbox(why)),
            (Ok(_), None) => {}
            (Err(e), None) => {
                return match navigation_of(url, &e) {
                    Some(nav) => Ok(Outcome::Result(result::no_document(url, &pf, &nav, None, true, plan.rule.as_deref(), call_hosts, local_hosts))),
                    None => Err(Stop::Browser(failure_text(&e, NAVIGATE_BUDGET))),
                };
            }
        }
        let mut pf_run = pf.clone();
        let mut login_value: Option<Value> = None;
        let mut mark = mark;
        if let Some(ask) = &req.login {
            match sign_in_phase(b, page, req, ask, world, url, check.as_ref(), act, &mut pf_run, *established) {
                Phase::Done(result, armed) => {
                    login_value = Some(result);
                    mark = armed;
                }
                Phase::Pin(why) => return Err(Stop::Sandbox(why)),
                Phase::Fail(why) | Phase::Raised(why) => return Err(Stop::Browser(why)),
                Phase::NoDocument(nav, result) => {
                    let mut none = result::no_document(url, &pf_run, &nav, None, true, plan.rule.as_deref(), call_hosts, local_hosts);
                    result::set(&mut none, "login", result);
                    return Ok(Outcome::Result(none));
                }
            }
        }
        let ready = if with_ready { prepared.ready.as_ref() } else { None };
        let facts = Facts {
            preflight: &pf_run,
            window: None,
            blackhole: true,
            widened,
            call_hosts,
            local_hosts,
            rule: plan.rule.as_deref(),
            device: None,
            check: check.as_ref(),
            login: login_value.as_ref(),
            scrubbed,
            fail_raw: Some(raw),
            pin_raw: Some(pinned),
            app: None,
        };
        Ok(watched(b, page, req, ready, mark, url, &plan.effective, world, hooks, &facts, act))
    }
}

/// `text` with every credential value in play taken out (a raise's message is a string the app under test can reach).
fn clean(text: &str, secrets: &[String]) -> String {
    if secrets.is_empty() {
        return text.to_string();
    }
    let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
    match script_signin::scrub_whole(&Value::Str(text.to_string()), &held) {
        Value::Str(s) => s,
        _ => String::new(),
    }
}
