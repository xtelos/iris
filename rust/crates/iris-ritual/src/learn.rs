//! `iris learn` (P8-43), a port of `iris/learn.py`: measure an app, and PRINT a profile stanza somebody can review.
//!
//! IT PRINTS AND DOES NOT WRITE `profiles.py`: a profile is a reviewed artifact, it decides what `pass` MEANS for an app, and a tool that edited that file behind a reviewer's back
//! would turn a reviewed artifact into a generated one. (`--write` saves a profile FILE, a different and narrower thing: [`iris_session::localprofiles::write`], from the CLI.)
//!
//! THE EVIDENCE IS PRINTED BESIDE THE STANZA, per route: how many samples were taken, the worst mount measured, how many canvases were counted, and what the crawl could not reach.
//!
//! **How the mount is measured**, and it is the frame series and not a timer: [`crate::motion`] films the LOAD (the film starts first and the navigation is sent from inside it,
//! `begin_navigation`), and the mount is the timestamp of the last frame that differs SUBSTANTIALLY from the one before it, compared as DECODED PIXELS in a scratch document at
//! iris's own channel tolerance, with "substantially" borrowed from [`crate::sweep::SAME_PICTURE_FRACTION`].
//!
//! **A page that never settles is reported, never timed.** If it is still repainting substantially near the end of the film, there is no mount to measure and iris says so: a
//! number invented there would become a settle budget, and a settle budget is the one field that changes what `pass` means. So does a film iris's own frame cap TRUNCATED.
//!
//! **The budget is twice the worst mount** ([`settle_budget`]), `CLAUDE.md`'s rule and not a choice made here, and it is checked against the quantity `settle` consumes
//! ([`verify_budget`]) before it is printed.
//!
//! **Canvas routes are declared only where a canvas was counted**: a route with no canvas found is absent, and the evidence says how many samples said so.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use iris_cdp::{Browser, CdpError, Deadline, Navigated, Page};
use iris_verdict::{arms, pystr, Value};

use crate::baseline::DEFAULT_CHANNEL_TOLERANCE;
use crate::motion::{self, Ask, Series};
use crate::oneshot::{failure_text, navigation_of};
use crate::sandbox_pin::Check;
use crate::reads::PageReads;
use crate::settle::{wait_for_capture, RealClock};
use crate::visual::Scratch;
use crate::{canvas, closed, pagejs, pyurl, sweep};

/// How deep the crawl follows same-origin links.
pub const DEFAULT_DEPTH: i64 = 2;
/// The most routes iris will visit.
pub const DEFAULT_MAX_ROUTES: i64 = 25;
/// The whole crawl's wall-clock ceiling, seconds.
pub const DEFAULT_MAX_SECONDS: f64 = 300.0;
/// How long each route is filmed.
pub const DEFAULT_FILM_SECONDS: f64 = 14.0;
/// Frames per second the film is sized for.
pub const ASSUMED_FPS: i64 = 70;
/// Frames are downscaled for the mount measurement.
pub const FRAME_WIDTH: i64 = 640;
/// How many times each route is filmed.
pub const DEFAULT_SAMPLES: i64 = 2;
/// A last change later than this fraction of the film's DURATION means the page was still going when the film ended. AGAINST THE CLOCK, NOT THE FRAME COUNT: a screencast is
/// change-driven, so a page that settles stops producing frames and the last frame IS the last change.
pub const UNSETTLED_FRACTION: f64 = 0.9;
/// Frames pushed to the scratch target per round trip.
const PUSH_BATCH: usize = 6;
/// How long the crawl watches a page hold still before reading its links.
pub const DEFAULT_LINK_SETTLE: f64 = 2.0;
/// `Browser.navigate(url, timeout=20.0)`'s budget in the crawl, the samples and the budget check.
pub const NAVIGATE_TIMEOUT: f64 = 20.0;

const FRAMES_NAME: &str = "__iris_frames";

/// `learn.RESULT_KEYS`.
pub const RESULT_KEYS: [&str; 11] = ["state", "arm", "reason", "start", "routes", "stanza", "evidence", "unreachable", "skipped", "ambiguous", "budget_check"];

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn strings(items: &[String]) -> Value {
    Value::List(items.iter().map(|x| s(x)).collect())
}

/// `learn.result(state, start, reason, **extra)`: the full-shaped answer, every key of [`RESULT_KEYS`] present, stamped with its arm. `extra` replaces a key in place or is appended in
/// the order given (`profile_file`).
#[must_use]
pub fn result(state: &str, start: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out: Vec<(String, Value)> = RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let put = |out: &mut Vec<(String, Value)>, key: &str, value: Value| match out.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = value,
        None => out.push((key.to_string(), value)),
    };
    put(&mut out, "state", s(state));
    put(&mut out, "reason", s(reason));
    // the url this run was handed, as it may be printed
    put(&mut out, "start", s(&iris_verdict::userinfo::mask_url(start)));
    put(&mut out, "routes", Value::List(Vec::new()));
    put(&mut out, "stanza", Value::Null);
    for key in ["evidence", "unreachable", "skipped", "ambiguous"] {
        put(&mut out, key, Value::List(Vec::new()));
    }
    put(&mut out, "budget_check", Value::Null);
    for (key, value) in extra {
        put(&mut out, key, value);
    }
    let mut value = Value::Dict(out);
    arms::stamp(&mut value);
    value
}

/// The text of a browser error as the Python prints it (`str(exc)`): a navigation that produced no document says its own reason.
fn err_text(url: &str, e: &CdpError, budget: f64) -> String {
    match navigation_of(url, e) {
        Some(nav) => nav.reason,
        None => failure_text(e, Duration::from_secs_f64(budget.max(0.0))),
    }
}

fn secs(x: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(x.max(0.0)))
}

/// D-14 (P8-48c stage 3): a document of a PINNED learn run came under a certificate the pin did not sign, or the leaf check could not read it, or it is Chrome's own error page. The sentence is the
/// refusal's own. It ends the WHOLE run as `refused:sandbox`: nothing the run held is kept (no film, no row, no route, no budget), and nothing is tried again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused(pub String);

/// Why one load of the run did not give a document.
enum Load {
    /// The browser's own failure or the navigation that gave no document: the caller words it as it always did.
    Cdp(CdpError),
    Refused(String),
}

/// One load of a document, as `Browser.navigate` makes it, with the leaf check of a pinned run: the certificate is read as the document commits and BEFORE anything of the page is read, and a
/// document that committed as Chrome's own error page is refused (a film and a link read have no arm to judge it). `Ok` is the commit (`loader_id` names the document that was checked).
fn load(b: &Browser, page: &Page, url: &str, timeout: f64, check: Option<&Check>) -> Result<Navigated, Load> {
    let Some(check) = check else { return b.navigate(page, url, secs(timeout)).map_err(Load::Cdp) };
    let (answer, refusal) = check.navigate(b, page, url, secs(timeout));
    if let Some(why) = refusal {
        return Err(Load::Refused(why));
    }
    let nav = answer.map_err(Load::Cdp)?;
    if let Some(error) = &nav.error_text {
        return Err(Load::Refused(check.error_document(url, error)));
    }
    Ok(nav)
}

/// The film's own bounds, before a single frame is compared: the seconds the film RAN (never the seconds that were asked for), or why no mount can be read from it. Nothing here
/// needs a browser, which is what lets a unit test hold the three refusals: a film that did not run, a duration iris cannot measure against, and a TRUNCATED film.
fn film_that_ran(series: &Series, film_seconds: f64) -> Result<f64, String> {
    let frames = &series.frames;
    if series.state != "filmed" || frames.len() < 2 {
        let why = if series.reason.is_empty() { series.state.clone() } else { series.reason.clone() };
        return Err(format!("iris could not film this route: {why}"));
    }
    // THE FILM THAT RAN, never the film that was ASKED FOR: `elapsed` is how long the pump ran, `seconds` the clamped request, and a caller's `deadline` can cut the pump short
    let mut film_seconds = film_seconds;
    if let Some(ran) = series.elapsed.filter(|r| r.is_finite() && *r > 0.0) {
        film_seconds = ran;
    }
    if !(film_seconds.is_finite() && film_seconds > 0.0) {
        // WITHOUT KNOWING HOW LONG IRIS LOOKED, "it stopped changing at 7.9s" cannot be told from "it was still going when iris gave up"
        return Err(format!(
            "iris was told the film ran {} seconds, which is not a duration it can measure against, so it cannot say whether this route finished",
            pystr::float_repr(film_seconds)
        ));
    }
    if series.dropped_frames > 0 {
        // THE FILM ENDED FOR IRIS'S REASONS, NOT THE PAGE'S, so its last frame says nothing about whether the page stopped
        return Err(format!(
            "iris's own film was truncated ({} frame(s) dropped at the cap), so it ended before the page did and cannot say when this route stopped changing. Film it for less time, or raise the frame cap",
            series.dropped_frames
        ));
    }
    Ok(film_seconds)
}

/// `learn.mount_seconds(b, series, film_seconds)`: when this film stopped changing, in seconds, or `None` with the reason. `None` is "no mount to measure", never zero, and the two
/// are different facts: a page still changing at the end of the film has not settled, and a page that never changed at all was finished before iris looked.
#[must_use]
pub fn mount_seconds(b: &Browser, series: &Series, film_seconds: f64) -> (Option<f64>, Option<String>) {
    let film_seconds = match film_that_ran(series, film_seconds) {
        Ok(s) => s,
        Err(why) => return (None, Some(why)),
    };
    let frames = &series.frames;
    let sources: Vec<&[u8]> = frames.iter().map(|f| f.data.as_slice()).collect();
    let read = (|| -> Result<Value, CdpError> {
        let scratch = Scratch::open(b, 60.0)?;
        scratch.load_frames(&sources, FRAMES_NAME, PUSH_BATCH)?;
        scratch.json_call_over(pagejs::learn_mount_function(), FRAMES_NAME, &[Value::Int(DEFAULT_CHANNEL_TOLERANCE), Value::Float(sweep::SAME_PICTURE_FRACTION)])
    })();
    let reading = match read {
        Ok(r) => r,
        Err(e) => return (None, Some(format!("iris filmed this route and could not compare it: {}", failure_text(&e, Duration::ZERO)))),
    };
    let Some(Value::Int(idx)) = reading.get("last_change") else {
        return (None, Some("the comparison answered nothing iris could read".to_string()));
    };
    if *idx < 0 {
        // NO SUBSTANTIAL REPAINT ANYWHERE IN THE FILM. The page was already finished when the film began; reporting 0.0 would be a claim that it mounted instantly.
        return (
            None,
            Some(
                "no frame of this film differs substantially from the one before it, so this route was already finished before iris started looking and there is no mount in the film to measure"
                    .to_string(),
            ),
        );
    }
    // THE LAST SUBSTANTIAL CHANGE, never the last frame of any kind: a page with a sub-threshold animation never stops producing frames at all
    let when = usize::try_from(*idx).ok().and_then(|i| frames.get(i)).map_or(0.0, |f| f.t);
    if when > film_seconds * UNSETTLED_FRACTION {
        return (
            None,
            Some(format!(
                "this route was still repainting substantially {when:.2}s into a {film_seconds:.1}s film, so it had not finished when iris stopped looking and there is no mount here to measure: a number would become a settle budget"
            )),
        );
    }
    (Some(when), None)
}

/// `learn.settle_budget(worst_mount)`: the budget to declare for a worst measured mount, or 0.0 for none. TWICE the mount, rounded up: the stability window is a quarter of the
/// budget and a late-mounting app needs two passes, so a run costs about `mount + budget/2` and a budget equal to the mount cannot see the app finish.
#[must_use]
pub fn settle_budget(worst_mount: Option<f64>) -> f64 {
    match worst_mount {
        Some(w) if w.is_finite() && w > 0.0 => (w * 2.0).ceil(),
        _ => 0.0,
    }
}

/// `learn.verify_budget(b, url, budget)`: does the app actually SETTLE under this budget. `(ok, watched, reason)`.
///
/// THE NUMBER THIS COMMAND EMITS MUST BE THE QUANTITY `settle` CONSUMES: `learn` measures PIXEL repaints and `wait_for_capture` requires the CONTENT DIGEST to change once, and an
/// entrance animation is invisible to it. A number that makes the app it measured fail is worse than no number, so the field is emitted only when iris has WATCHED that app settle
/// under it.
///
/// `check` is the leaf check of a pinned run (D-14): the document is read as it commits, and the tab must still be on it when the watch ends.
///
/// # Errors
/// [`Refused`].
pub fn verify_budget(b: &Browser, page: &Page, url: &str, budget: f64, timeout: f64, check: Option<&Check>) -> Result<(bool, Option<f64>, Option<String>), Refused> {
    let nav = match load(b, page, url, timeout, check) {
        Ok(n) => n,
        Err(Load::Refused(why)) => return Err(Refused(why)),
        Err(Load::Cdp(e)) => return Ok((false, None, Some(format!("iris could not watch {} settle: {}", iris_verdict::userinfo::mask_url(url), err_text(url, &e, timeout))))),
    };
    let mut reads = PageReads::new(b, page);
    let watched = wait_for_capture(&mut reads, &RealClock::new(), Some(budget));
    if let (Some(c), Some(loader)) = (check, nav.loader_id.as_deref()) {
        c.still_on(b, page, loader).map_err(Refused)?;
    }
    if watched.settled == Some(true) {
        return Ok((true, Some(watched.watched), None));
    }
    let said = watched.why.clone().unwrap_or_else(|| match watched.settled {
        Some(false) => "False".to_string(),
        _ => "None".to_string(),
    });
    Ok((
        false,
        Some(watched.watched),
        Some(format!(
            "iris watched {} for {:.2}s at a {budget:.1}s budget and it did not settle ({said}), so that budget would turn this app's own verdicts into `unverified`. The mount below is a PIXEL reading and `settle` counts CONTENT changes: an entrance animation or an opacity move moves pixels and moves none of chars, nodes, elements or painted",
            iris_verdict::userinfo::mask_url(url),
            watched.watched
        )),
    ))
}

/// `learn.stanza(name, port, routes, canvas_routes, budget, host, scheme)`: the profile stanza, as text. Printed for review, never written.
#[must_use]
pub fn stanza(name: &str, port: u32, routes: &[String], canvas_routes: &[String], budget: f64, host: Option<&str>, scheme: Option<&str>) -> String {
    let mut lines = vec![format!("    \"{name}\": Profile("), format!("        \"{name}\", {port},")];
    // `profiles.LOCAL_HOSTS`, never a private copy: a private list missed `::1` and rendered `http://::1:4321/x`
    if let Some(h) = host.filter(|h| !h.is_empty() && !iris_session::shipped::LOCAL_HOSTS.contains(h)) {
        lines.push(format!("        host={},", pystr::str_repr(h)));
    }
    if let Some(sc) = scheme.filter(|sc| !sc.is_empty() && *sc != "http") {
        lines.push(format!("        scheme={},", pystr::str_repr(sc)));
    }
    let list = |items: &[String]| -> String {
        if items.is_empty() {
            String::new()
        } else {
            items.iter().map(|r| format!("\n            {},", pystr::str_repr(r))).collect::<String>() + "\n        "
        }
    };
    lines.push(format!("        routes=({}),", list(routes)));
    if !canvas_routes.is_empty() {
        lines.push(format!("        canvas_routes=({}),", list(canvas_routes)));
    }
    if budget != 0.0 {
        lines.push(format!("        settle={budget:.1},"));
    }
    lines.push("    ),".to_string());
    lines.join("\n")
}

/// A route the crawl could not read links from (`unreachable`): `no_document` is a link that was a FILE (P7-12), kept apart so the caller can tell a start url that is a file (a
/// named refusal) from a link that was one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unreachable {
    pub route: String,
    pub reason: String,
    pub no_document: bool,
}

impl Unreachable {
    fn new(route: &str, reason: String) -> Unreachable {
        Unreachable { route: route.to_string(), reason, no_document: false }
    }

    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut items = vec![("route".to_string(), s(&self.route)), ("reason".to_string(), s(&self.reason))];
        if self.no_document {
            items.push(("no_document".to_string(), Value::Bool(true)));
        }
        Value::Dict(items)
    }
}

/// `learn._path_of(url)`: the path, query and fragment of the url as a route (`/` for none).
#[must_use]
pub fn path_of(url: &str) -> String {
    let Ok(parts) = pyurl::urlsplit(url) else { return "/".to_string() };
    let path = if parts.path.is_empty() { "/".to_string() } else { parts.path };
    let query = if parts.query.is_empty() { String::new() } else { format!("?{}", parts.query) };
    let fragment = if parts.fragment.is_empty() { String::new() } else { format!("#{}", parts.fragment) };
    format!("{path}{query}{fragment}")
}

/// `learn._join(start, path)`: the start url's own scheme and host (`urlunsplit((scheme, netloc, "", "", ""))`), then the route.
#[must_use]
pub fn join(start: &str, path: &str) -> String {
    match pyurl::urlsplit(start) {
        Ok(parts) => format!("{}{path}", parts.origin()),
        Err(_) => path.to_string(),
    }
}

/// `learn.crawl(b, start, depth, max_routes, deadline, timeout, link_settle, seeds)`: same-origin paths reachable from `start`, breadth first and bounded; `(routes, unreachable)`.
/// Navigates, reads links, and judges nothing.
///
/// A route that yields NO links at all is recorded as such rather than passed over: on a client-rendered app it is the signal that the crawl read the page too early, and a crawl that
/// quietly finds nothing emits a profile claiming the app has one page. SEEDED ROUTES exist because a link crawl is structurally blind to an app that routes by BUTTON: a seed is a
/// route the caller already knows and is never crawled from.
///
/// `check` is the leaf check of a pinned run (D-14): every route's document is read as it commits, the tab must still be on that document when its links are read, and the first document that
/// fails either ends the crawl as [`Refused`].
///
/// # Errors
/// [`Refused`].
#[allow(clippy::too_many_arguments)]
pub fn crawl(b: &Browser, page: &Page, start: &str, depth: i64, max_routes: usize, deadline: Option<Instant>, timeout: f64, link_settle: f64, seeds: &[String], check: Option<&Check>) -> Result<(Vec<String>, Vec<Unreachable>), Refused> {
    let first = path_of(start);
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::from([first.clone()]);
    let mut order: Vec<String> = vec![first.clone()];
    let mut unreachable: Vec<Unreachable> = Vec::new();
    let mut frontier: VecDeque<(String, i64)> = VecDeque::from([(first, 0)]);
    for p in seeds {
        if !p.is_empty() && !seen.contains(p) && order.len() < max_routes {
            seen.insert(p.clone());
            order.push(p.clone());
        }
    }
    let links = pagejs::learn_links();
    while !frontier.is_empty() && order.len() < max_routes {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        let Some((path, at)) = frontier.pop_front() else { break };
        if at >= depth {
            continue;
        }
        let url = join(start, &path);
        let mut refusal: Option<String> = None;
        let found: Result<Vec<String>, CdpError> = (|| {
            let nav = match load(b, page, &url, timeout, check) {
                Ok(n) => n,
                Err(Load::Cdp(e)) => return Err(e),
                Err(Load::Refused(why)) => {
                    refusal = Some(why.clone());
                    return Err(CdpError::Refused(why));
                }
            };
            // WAIT FOR THE APP TO MOUNT BEFORE READING ITS LINKS: a client-rendered app mounts its nav after `readyState`, and the crawl found ONE route on a hash-routed app without this
            let mut reads = PageReads::new(b, page);
            let _ = wait_for_capture(&mut reads, &RealClock::new(), Some(link_settle));
            // D-14: the links are read off the document whose certificate was read, never off one a script loaded since
            if let (Some(c), Some(loader)) = (check, nav.loader_id.as_deref()) {
                if let Err(why) = c.still_on(b, page, loader) {
                    refusal = Some(why.clone());
                    return Err(CdpError::Refused(why));
                }
            }
            let raw = closed::probe_top(b, page, &links, timeout)?;
            let parsed = match &raw {
                Value::Str(text) => iris_state::json::loads_probe(text.as_bytes()).ok(),
                _ => None,
            };
            match parsed {
                Some(Value::List(items)) => Ok(items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()),
                _ => Err(CdpError::Refused("the page's links were not a list iris could read".to_string())),
            }
        })();
        if let Some(why) = refusal {
            return Err(Refused(why));
        }
        let found = match found {
            Ok(f) => f,
            Err(e) => {
                if let Some(nav) = navigation_of(&url, &e) {
                    // A FILE IS NOT A ROUTE OF THE APP (P7-12): reported as unreachable with its own sentence and DROPPED from the routes, because a route that stays in `order` is a
                    // route `measure` films and `stanza` emits
                    unreachable.push(Unreachable { route: path.clone(), reason: nav.reason, no_document: true });
                    order.retain(|r| *r != path);
                } else {
                    unreachable.push(Unreachable::new(&path, failure_text(&e, Duration::from_secs_f64(timeout))));
                }
                continue;
            }
        };
        if found.is_empty() {
            unreachable.push(Unreachable::new(&path, "this page offered no same-origin links at all, so the crawl could not go on from it".to_string()));
        }
        for p in found {
            if seen.contains(&p) || order.len() >= max_routes {
                continue;
            }
            seen.insert(p.clone());
            order.push(p.clone());
            frontier.push_back((p, at + 1));
        }
    }
    Ok((order, unreachable))
}

/// `learn.split_anchors(routes)`: `(routes, ambiguous)`, the fragment links that share a path with a route.
///
/// A LINK WITH A FRAGMENT IS EITHER A ROUTE OR A SCROLL TARGET, and nothing in the DOM says which. So they are SEPARATED rather than guessed at: a fragment link whose bare path is
/// already a route is reported as ambiguous, and the caller who knows it is a route passes `--route`. A fragment link whose path is NOT otherwise a route stays a route, because
/// there is nothing for it to be an anchor INTO.
#[must_use]
pub fn split_anchors(routes: &[String]) -> (Vec<String>, Vec<String>) {
    let bare_of = |r: &str| -> String {
        let head = r.split_once('#').map_or(r, |(h, _)| h);
        if head.is_empty() { "/".to_string() } else { head.to_string() }
    };
    let bare: std::collections::HashSet<String> = routes.iter().filter(|r| !r.contains('#')).map(|r| bare_of(r)).collect();
    let (mut keep, mut ambiguous) = (Vec::new(), Vec::new());
    for r in routes {
        if r.contains('#') && bare.contains(&bare_of(r)) {
            ambiguous.push(r.clone());
        } else {
            keep.push(r.clone());
        }
    }
    (keep, ambiguous)
}

/// One route's evidence (`learn.measure`'s row): samples taken, the mounts measured, the worst, the canvas census.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub route: String,
    pub samples: i64,
    pub mounts: Vec<f64>,
    pub worst_mount: Option<f64>,
    pub canvases: Option<Value>,
    pub census: Option<Value>,
    pub notes: Vec<String>,
}

impl Row {
    #[must_use]
    pub fn to_value(&self) -> Value {
        Value::Dict(vec![
            ("route".to_string(), s(&self.route)),
            ("samples".to_string(), Value::Int(self.samples)),
            ("mounts".to_string(), Value::List(self.mounts.iter().map(|m| Value::Float(*m)).collect())),
            ("worst_mount".to_string(), self.worst_mount.map_or(Value::Null, Value::Float)),
            ("canvases".to_string(), self.canvases.clone().unwrap_or(Value::Null)),
            ("census".to_string(), self.census.clone().unwrap_or(Value::Null)),
            ("notes".to_string(), strings(&self.notes)),
        ])
    }

    /// `row["canvases"]` as a truth value: a canvas was COUNTED. `None` is "iris could not count", and it is never a canvas.
    #[must_use]
    pub fn has_canvas(&self) -> bool {
        matches!(&self.canvases, Some(Value::Int(n)) if *n != 0) || matches!(&self.canvases, Some(Value::BigInt(_)))
    }
}

/// `learn.measure(b, start, routes, samples, film_seconds, deadline, timeout)`: per-route evidence.
///
/// THE FILM HAS TO SPAN THE LOAD, so the film starts FIRST and the navigation is sent from inside it as a RAW `Page.navigate` (`begin_navigation`), which returns on COMMIT rather than
/// on load: `Browser.navigate` polls `readyState`, so it would return only once the page had loaded and the film would start after the very thing it is meant to measure. Starting the
/// stream first is also P4-03's finding respected: `Page.startScreencast` returned ZERO FRAMES on a WebGL route in 10 of 12 runs when started after the navigation had settled.
///
/// **`check` is the leaf check of a pinned run (D-14), and a film is the one load that cannot block on it:** the film starts first, so the navigation is sent from inside it. The commit is
/// read by [`Check::begin_navigation`] AT THE COMMIT, before the film's first frame of the page, and once more when the film ends the tab must still be on the loader that was read
/// (`Check::still_on`: a script that loaded another document of the origin during the film put a document on screen whose certificate nobody read). A certificate the pin did not sign,
/// one that could not be read, a commit that is Chrome's own error page and a document that is not the one read each END THE RUN as [`Refused`]: the film is dropped and no row is built.
///
/// # Errors
/// [`Refused`].
#[allow(clippy::too_many_arguments)]
pub fn measure(b: &Browser, page: &Page, start: &str, routes: &[String], samples: i64, film_seconds: f64, deadline: Option<Instant>, timeout: f64, check: Option<&Check>) -> Result<Vec<Row>, Refused> {
    let mut out = Vec::new();
    for route in routes {
        let url = join(start, route);
        let mut row = Row { route: route.clone(), samples: 0, mounts: Vec::new(), worst_mount: None, canvases: None, census: None, notes: Vec::new() };
        for _ in 0..samples.max(1) {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                row.notes.push("the crawl's wall-clock budget ran out before this route had all its samples".to_string());
                break;
            }
            // AWAY FIRST, so the film is of a load rather than of whatever the previous route left on screen
            if let Err(e) = b.navigate(page, "about:blank", secs(timeout)) {
                row.notes.push(format!("iris could not visit this route: {}", err_text("about:blank", &e, timeout)));
                break;
            }
            let mut ask = Ask::new(film_seconds);
            ask.deadline = deadline;
            ask.max_frames = motion::MAX_MAX_FRAMES.min((film_seconds * ASSUMED_FPS as f64) as i64 + 60);
            ask.max_width = Some(FRAME_WIDTH);
            let refusal: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
            let commit: std::cell::RefCell<Option<Navigated>> = std::cell::RefCell::new(None);
            let begin = || -> Result<(), CdpError> {
                let Some(c) = check else { return b.begin_navigation(page, &url) };
                match c.begin_navigation(b, page, &url, secs(timeout)) {
                    Ok(nav) => {
                        *commit.borrow_mut() = nav;
                        Ok(())
                    }
                    Err(why) => {
                        *refusal.borrow_mut() = Some(why.clone());
                        Err(CdpError::Refused(why))
                    }
                }
            };
            let series = motion::capture_with(b, page, &ask, Some(&begin));
            if let Some(why) = refusal.take() {
                // THE FILM IS DROPPED: what it filmed is a document nobody judged
                return Err(Refused(why));
            }
            if let Some(nothing) = b.navigation_outcome() {
                // THE FILM IS OF ABOUT:BLANK, so there is no mount to measure and no route to emit: the sample is not counted, and the route reports `samples: 0`
                let reason = navigation_of(&url, &nothing).map_or_else(|| nothing.to_string(), |n| n.reason);
                row.notes.push(format!("iris could not visit this route: {reason}"));
                break;
            }
            if let Some(c) = check {
                // D-14: nothing of the page is read (the census, the mount) until the document on screen is the one whose certificate was read
                match commit.borrow().as_ref() {
                    Some(nav) => match (&nav.error_text, nav.loader_id.as_deref()) {
                        (Some(error), _) => {
                            // an errorText is Chrome's own error page (a certificate it refused: nothing to read, nothing to measure) OR a navigation that committed nothing (a 204): the tab says which
                            if c.document(b, page).map_err(Refused)?.1.starts_with("chrome-error:") {
                                return Err(Refused(c.error_document(&url, error)));
                            }
                            let why = navigation_of(&url, &CdpError::NoDocument { kind: "stopped", detail: error.clone() }).map_or_else(|| error.clone(), |n| n.reason);
                            row.notes.push(format!("iris could not visit this route: {why}"));
                            break;
                        }
                        (None, Some(loader)) => c.still_on(b, page, loader).map_err(Refused)?,
                        (None, None) => return Err(Refused(c.error_document(&url, "the browser reported no new document for the navigation"))),
                    },
                    None => return Err(Refused(c.error_document(&url, "the navigation is not to the sandbox's origin"))),
                }
            }
            let census = canvas::census(b, page, None);
            row.samples += 1;
            let (seconds, why) = mount_seconds(b, &series, film_seconds);
            match seconds {
                None => row.notes.push(why.unwrap_or_default()),
                Some(sec) => row.mounts.push(motion::round(sec, 3)),
            }
            // A CENSUS IS A SNAPSHOT AND ONE SNAPSHOT CANNOT DESCRIBE A PAGE THAT CHANGES: it is merged across every sample AND across two instants within each
            row.census = canvas::merge(row.census.take(), census);
            std::thread::sleep(Duration::from_millis(400));
            row.census = canvas::merge(row.census.take(), canvas::census(b, page, None));
        }
        row.worst_mount = row.mounts.iter().copied().fold(None, |best: Option<f64>, m| Some(best.map_or(m, |x| if m > x { m } else { x })));
        // NEVER 0 FROM A READ THAT DID NOT RUN: `canvases: None` is "iris could not count"
        row.canvases = row.census.as_ref().and_then(|c| c.get("total")).cloned();
        out.push(row);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn the_budget_is_twice_the_worst_mount_rounded_up_and_nothing_for_no_mount() {
        assert_eq!(settle_budget(Some(0.3)), 1.0);
        assert_eq!(settle_budget(Some(0.5)), 1.0);
        assert_eq!(settle_budget(Some(0.51)), 2.0);
        assert_eq!(settle_budget(Some(12.4)), 25.0);
        assert_eq!(settle_budget(None), 0.0);
        assert_eq!(settle_budget(Some(0.0)), 0.0);
        assert_eq!(settle_budget(Some(f64::NAN)), 0.0);
        assert_eq!(settle_budget(Some(f64::INFINITY)), 0.0);
    }

    #[test]
    fn a_fragment_link_that_shares_a_path_with_a_route_is_ambiguous_and_one_with_no_such_path_stays_a_route() {
        let (keep, ambiguous) = split_anchors(&v(&["/", "/#proof", "/services#the-line", "/products", "/products#bay-01", "#/graph"]));
        // `#/graph` has the bare path `/`, which is a route, so it is ambiguous too (a hash route, which is why `--route` exists)
        assert_eq!(keep, v(&["/", "/services#the-line", "/products"]));
        assert_eq!(ambiguous, v(&["/#proof", "/products#bay-01", "#/graph"]));
        // a route is bare when it carries no fragment: `/a?x#y` shares no path with `/a?x`'s bare form unless that exact route is listed
        let (keep, ambiguous) = split_anchors(&v(&["/a", "/a?q=1#z"]));
        assert_eq!((keep, ambiguous), (v(&["/a", "/a?q=1#z"]), Vec::new()));
    }

    #[test]
    fn the_stanza_is_the_text_a_reviewer_pastes() {
        let got = stanza("zed", 4321, &v(&["/", "#/a"]), &v(&["#/a"]), 3.0, Some("localhost"), Some("http"));
        assert_eq!(got, "    \"zed\": Profile(\n        \"zed\", 4321,\n        routes=(\n            '/',\n            '#/a',\n        ),\n        canvas_routes=(\n            '#/a',\n        ),\n        settle=3.0,\n    ),");
        // a host that is not local and a scheme that is not http are said; `::1` is local; no routes is an empty tuple; no budget is no line
        let got = stanza("x", 443, &[], &[], 0.0, Some("example.com"), Some("https"));
        assert_eq!(got, "    \"x\": Profile(\n        \"x\", 443,\n        host='example.com',\n        scheme='https',\n        routes=(),\n    ),");
        assert!(!stanza("x", 1, &[], &[], 0.0, Some("::1"), Some("http")).contains("host="));
        // a route with a quote in it is a Python repr, not a JSON string
        assert!(stanza("x", 1, &v(&["/it's"]), &[], 0.0, None, None).contains("\"/it's\","));
    }

    #[test]
    fn a_route_is_the_path_query_and_fragment_and_joins_back_onto_the_origin() {
        assert_eq!(path_of("http://h:1/"), "/");
        assert_eq!(path_of("http://h:1"), "/");
        assert_eq!(path_of("http://h:1/a;b?q=1#/x"), "/a;b?q=1#/x");
        assert_eq!(path_of("http://h:1/#/graph"), "/#/graph");
        assert_eq!(join("http://h:1/a?b#c", "/z"), "http://h:1/z");
        assert_eq!(join("http://[::1]:7/", "#/x"), "http://[::1]:7#/x");
    }

    #[test]
    fn the_result_is_full_shaped_stamped_and_carries_an_extra_after_the_keys() {
        let r = result("unreachable", "http://h/", "nothing answered", vec![("profile_file", Value::Null)]);
        let Value::Dict(items) = &r else { panic!() };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["state", "arm", "reason", "start", "routes", "stanza", "evidence", "unreachable", "skipped", "ambiguous", "budget_check", "profile_file"]);
        assert_eq!(r.get("arm").and_then(Value::as_str), Some("unreachable"));
        assert_eq!(r.get("routes"), Some(&Value::List(Vec::new())));
        assert_eq!(r.get("stanza"), Some(&Value::Null));
    }

    #[test]
    fn a_row_reads_a_canvas_only_where_one_was_counted() {
        let mut row = Row { route: "/".into(), samples: 1, mounts: vec![], worst_mount: None, canvases: None, census: None, notes: vec![] };
        assert!(!row.has_canvas(), "iris could not count is not a canvas");
        row.canvases = Some(Value::Int(0));
        assert!(!row.has_canvas());
        row.canvases = Some(Value::Int(2));
        assert!(row.has_canvas());
    }

    fn film(frames: &[f64], dropped: u64, elapsed: Option<f64>) -> Series {
        Series {
            state: "filmed".to_string(),
            reason: String::new(),
            frames: frames.iter().map(|t| crate::motion::FilmFrame { t: *t, bytes: 1, data: vec![0] }).collect(),
            dropped_frames: dropped,
            dropped_bytes: 0,
            bytes: 0,
            seconds: None,
            attempts: 1,
            adjusted: Vec::new(),
            elapsed,
        }
    }

    #[test]
    fn a_truncated_film_cannot_say_the_page_settled() {
        // a hash route on a canvas page: 64 frames dropped at the cap, last frame at 6.53 s of an 8 s film. Without this the unsettled test read 6.53 < 7.2 and called it settled
        let why = film_that_ran(&film(&[0.0, 6.53], 64, None), 8.0).unwrap_err();
        assert!(why.contains("truncated"), "{why}");
        assert!(why.contains("64 frame(s) dropped"), "{why}");
        // the control: the same film untruncated is a film that ran 8 s
        assert_eq!(film_that_ran(&film(&[0.0, 6.53], 0, None), 8.0), Ok(8.0));
    }

    #[test]
    fn a_film_duration_iris_cannot_use_yields_no_mount_and_the_film_that_ran_beats_the_one_asked_for() {
        // `nan`, `inf`, 0 and a negative each made `film_seconds and when > film_seconds * FRACTION` false in the Python before the fix, so a still-repainting page emitted a budget
        for bad in [f64::NAN, f64::INFINITY, 0.0, -3.0] {
            let why = film_that_ran(&film(&[0.0, 7.9], 0, None), bad).unwrap_err();
            assert!(why.contains("not a duration"), "{bad}: {why}");
        }
        // the pump's own `elapsed` is the film that ran, whatever was asked
        assert_eq!(film_that_ran(&film(&[0.0, 1.0], 0, Some(2.5)), 14.0), Ok(2.5));
        // a film that did not run says so, never a duration
        let mut none = film(&[0.0], 0, None);
        assert!(film_that_ran(&none, 8.0).unwrap_err().starts_with("iris could not film this route"));
        none.state = "refused:no-frames".to_string();
        none.reason = "no frame arrived".to_string();
        assert_eq!(film_that_ran(&none, 8.0).unwrap_err(), "iris could not film this route: no frame arrived");
    }
}

