//! The verify of one page (P8-29, P8-30): the page read the way `ritual._verify` reads it, and judged by the arms in the frozen Python's order
//! (`ritual_judge.ARM_ORDER`).
//!
//! **TWO DOORS.** [`shoot_result`] is `shoot`'s whole answer, native since P8-30: the frame survey and the readings that read a frame, the closed
//! shadow roots, the dialogs, the canvas census and the bounce, the hover visit, and the `unverified:elsewhere` and `unverified:moved` arms
//! (`premises` is gone: nothing is stopped at exit 70 any more). [`verify_page`] is the PROOF's verify (the planted proof and `graduation record`):
//! it reads a page iris itself serves, and a document that ended on another origin there is `unverified:not-looked`, never a verdict about a page
//! nobody asked for.
//!
//! The arms judged are the Python's, in its order, with its sentences: `unreachable`/`fail:status`, `fail:network`, `unverified:no-capture`,
//! `fail:blank`, `unverified:network`, `fail:console`, `unverified:unsettled`, `fail:invisible`/`unverified:invisible`, the five check arms
//! through the graduation gate (an arm that has not earned the right to block reports an ADVISORY finding and the arms below carry on), the
//! asked-for-and-blind `unverified:unmeasured` and the pass. Every probe runs in iris's isolated world (I-7).

use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, CdpError, Deadline, Page};
use iris_script::pyrepr;
use iris_verdict::{text, withhold, Value};

use crate::checks;
use crate::console::{self, Event};
use crate::graduation::{self, Ctx};
use crate::netwatch::{self, Network};
use crate::oneshot::{no_document_reason, ATTACH_BUDGET, NAVIGATE_BUDGET};
use crate::preflight;
use crate::sandbox;
use crate::readings::{self, count, num, ptxt};
use crate::reads::PageReads;
use crate::settle::{self, RealClock, Watched};
use crate::{clipping, closed, consts, contrast, scripts, visual};

/// `ritual_capture._BLANK_MAX_BYTES`: a capture this small or smaller is blank.
pub const BLANK_MAX_BYTES: usize = 1200;

/// What a verify is asked to do: the keyword arguments of `ritual.verify` the checks switch.
#[derive(Clone, Debug)]
pub struct Options {
    /// `settle`: the watch budget in seconds; `None` is the old sleep-and-capture timing.
    pub settle: Option<f64>,
    /// `contrast_arms`: the contrast arm may move a verdict (the reading is taken either way).
    pub contrast_arms: bool,
    /// `a11y_arms`: the accessibility arm may move a verdict, and the tree is read.
    pub a11y_arms: bool,
    /// The browser's window, the size the capture was taken at.
    pub window: (i64, i64),
    /// The resolver blackhole is on (`--allow-all-hosts` is off).
    pub blackhole: bool,
    /// The hosts the call and the profile widened the resolver rule with (`netwatch`'s scope).
    pub hosts: Vec<String>,
    /// `optional_requests`: exact request paths a profile declares may be absent (their 404 is waived and said, anything else fails).
    pub optional_requests: Vec<String>,
    /// `wide_by_design` (`scrolls_horizontally`): `fail:overflow` does not speak about this app.
    pub wide_by_design: bool,
    /// `stay`: a document that ended on another PATH of its origin reads `unverified:moved`.
    pub stay: bool,
}

impl Options {
    /// The options a check's registered keyword arguments make.
    #[must_use]
    pub fn for_check(spec: &checks::Spec) -> Options {
        let on = |k: &str| matches!(spec.setting(k), Some(checks::Kw::Bool(true)));
        let settle = match spec.setting("settle") {
            Some(checks::Kw::Float(f)) => Some(f),
            _ => None,
        };
        Options { settle, contrast_arms: on("contrast_arms"), a11y_arms: on("a11y_arms"), window: (1280, 800), blackhole: true, hosts: Vec::new(), optional_requests: Vec::new(), wide_by_design: false, stay: false }
    }
}

/// Everything the judge is allowed to decide from. A field is `None` where iris could not look: that is not a clean reading and reaches no arm.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    pub url: String,
    pub png: Option<Vec<u8>>,
    pub console_errors: Vec<String>,
    pub console_events: Vec<Event>,
    pub network: Option<Network>,
    /// The content predicate: `None` is not measured (it reaches no arm).
    pub dom: Option<Dom>,
    /// `frames.Survey.reading`: the frame survey the checks borrowed (`None`: nobody took one).
    pub frames: Option<Value>,
    /// The canvas census (`ritual_canvas.canvas_census`, merged): `None` when it could not be taken.
    pub canvases: Option<Value>,
    /// `hover_visit`'s gathering: what a plain `:hover` rule reveals, visited with a real mouse, and what iris could not see (`None`: nobody took one).
    pub hover: Option<Value>,
    pub settled: Option<bool>,
    pub settle_reason: Option<String>,
    pub ink: Option<Value>,
    pub images: Option<Value>,
    pub overflow: Option<Value>,
    /// The run looked at the page and asked for its horizontal geometry, so a `None` overflow is "iris could not read it" (`Evidence.overflow_asked`, C-10).
    pub overflow_asked: bool,
    /// UNDER A DEVICE whose page scale could not be read (P6-28): the contrast reading was withheld rather than made at a scale of 1.0, and this says so
    /// (`Evidence.device_blind`). `None` everywhere else.
    pub device_blind: Option<String>,
    pub wide_by_design: bool,
    /// `--stay` or a profile's `stay`: a same-origin PATH move may refuse the verdict (`unverified:moved`).
    pub stay: bool,
    pub occlusion: Option<Value>,
    pub contrast: Option<Value>,
    pub contrast_arms: bool,
    pub a11y: Option<Value>,
    pub a11y_arms: bool,
    /// Every dialog iris answered during the run (`Browser::dialog_log`, `_dialogs_of`): `None` is "not measured" and reaches no arm, `Some(empty)`
    /// is "measured, none was raised".
    pub dialogs: Option<Vec<iris_cdp::DialogRecord>>,
    /// The preflight's status AFTER the withdrawal rules ([`withdraw`]): `Some(n)`, `n >= 400` is rank 1, `fail:status`, above every arm that reads
    /// the page, because a server that answered 404 gave a real, non-blank error page that every render-based arm reads as fine. `None` is "no status
    /// claim" (the probe answered under 400, or its claim was withdrawn or unwitnessed).
    pub status: Option<i64>,
    /// Where the document ended (`current_url`, read after the capture), or `None` when it could not be read.
    pub final_url: Option<String>,
    /// The readiness wait's outcome (`ready::Waited::value` plus `rewatched`), or `None` when no condition was declared. An unmet one is
    /// `unverified:not-ready`, directly below the dialog arm and above everything that reads the capture; a MET one moves nothing.
    pub ready: Option<Value>,
    /// The route was bounced (`--bounce`): loaded, left, loaded again three times, so a remount that kills a canvas or a mount is seen.
    pub bounced: bool,
    /// What the FIRST mount read before the bounce: the capture, the DOM predicate (`None` is not measured), the console (`None` is not measured, and a
    /// full event buffer is that), whether it held still, and the canvas paint. `fail:remount` is emittable only against a first mount that was clean.
    pub pre_bounce_png: Option<Vec<u8>>,
    pub pre_bounce_dom: Option<DomState>,
    pub pre_bounce_console_errors: Option<Vec<String>>,
    pub pre_bounce_settled: Option<bool>,
    pub pre_bounce_canvas: Option<Vec<Value>>,
    /// The canvas paint AFTER the bounce, confirmed (`canvas::confirm`); `None` on a route that was not bounced or when it could not be read.
    pub canvas: Option<Vec<Value>>,
    /// The sign-in's outcome (`signin.perform`, plus its console and dialogs), or `None` when the run asked for no sign-in. A state that is not `signed-in` is
    /// `unverified:login`, above `fail:network`: the wrong page outranks everything measured about it.
    pub login: Option<Value>,
    /// The `--after` flow's outcome (`after.perform`), or `None` when no flow was asked for. A state that is not `opened` is `unverified:after`, below
    /// `fail:network` and above the dialog arm.
    pub after: Option<Value>,
    /// Where the document LANDED before an `--after` flow moved it (`landed_url`): `Some("")` when a flow ran and the landing could not be read (never the
    /// post-flow url, which would read the flow's own navigation as a move), `None` when no flow ran.
    pub landed_url: Option<String>,
}

/// What a bounced route read BEFORE it bounced (`_verify`'s `pre_*`): the first mount, the baseline `fail:remount` compares against.
#[derive(Clone, Debug, Default)]
pub struct Pre {
    pub settled: Option<bool>,
    pub watched: f64,
    pub png: Option<Vec<u8>>,
    pub console_errors: Option<Vec<String>>,
    pub dom: Option<DomState>,
    pub canvas: Option<Vec<Value>>,
    /// The census taken BEFORE the bounce destroyed the page (a canvas removed on remount is absent from a later one).
    pub census: Option<Value>,
}

/// What the content predicate found (`ritual_capture.dom_content_reading`'s tri-state).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomState {
    /// The page has content of its own (text, canvas, svg, img, video).
    Content,
    /// Nothing of its own AND no shown frame, object or embed AND no closed root left unread: the page really is empty.
    Empty,
    /// Nothing of its own, and a SHOWN frame, object or embed whose content iris did not read, a walk that gave up, or a closed shadow root iris knows
    /// of and could not read. iris's blindness, never `fail:blank`.
    Unread,
}

/// `DomReading`: `(state, frames, total)` plus `.truncated` and `.closed`.
#[derive(Clone, Debug)]
pub struct Dom {
    pub state: DomState,
    /// The frames for `Unread`, bounded by `_UNREAD_FRAMES_NAMED`, each `{src, scope, same_origin, urlless, w, h}`.
    pub frames: Vec<Value>,
    /// How many there really are.
    pub total: i64,
    /// The walk limit a cross-root walk stopped at.
    pub truncated: Option<i64>,
    /// `cdpdom.ClosedRoots.summary()` when the reading went looking for closed roots.
    pub closed: Option<Value>,
}

impl Evidence {
    fn state(&self) -> Option<DomState> {
        self.dom.as_ref().map(|d| d.state)
    }
}

/// How many unread frames the unread arm's sentence names, and how long each url may be.
const UNREAD_NAMED_IN_REASON: usize = 3;
const UNREAD_URL_LIMIT: usize = 120;

/// `ritual_attribution._unread_frames_clause`: "shows N frame(s) iris did not read: url (same-origin), ...", escaped and bounded.
fn unread_frames_clause(ev: &Evidence) -> String {
    let empty = Dom { state: DomState::Unread, frames: Vec::new(), total: 0, truncated: None, closed: None };
    let dom = ev.dom.as_ref().unwrap_or(&empty);
    let frames: Vec<&Value> = dom.frames.iter().filter(|f| matches!(f, Value::Dict(_))).collect();
    let total = if dom.total < 1 { frames.len() as i64 } else { dom.total };
    let mut walked = match dom.truncated {
        Some(cut) if cut != 0 => format!("iris stopped walking the page's DOM (open shadow roots included) after {cut} nodes, so the rest of it was never looked at"),
        _ => String::new(),
    };
    let closed = closed::clause(dom.closed.as_ref());
    if !closed.is_empty() {
        walked = if walked.is_empty() { closed } else { format!("{walked}; and {closed}") };
    }
    if total == 0 {
        return if walked.is_empty() { "shows a frame, object or embed whose content iris did not read".to_string() } else { walked };
    }
    let named: Vec<String> = frames
        .iter()
        .take(UNREAD_NAMED_IN_REASON)
        .map(|f| {
            let where_ = if f.get("urlless") == Some(&Value::Bool(true)) {
                ""
            } else {
                match f.get("same_origin") {
                    Some(Value::Bool(true)) => " (same-origin)",
                    Some(Value::Bool(false)) => " (cross-origin)",
                    _ => "",
                }
            };
            let address = f.get("src").and_then(Value::as_str).map(|u| Value::Str(iris_verdict::userinfo::mask_ref(u)));
            let src = ptxt(address.as_ref().or_else(|| f.get("src")), Some(UNREAD_URL_LIMIT));
            format!("{}{where_}", if src.is_empty() { "?" } else { &src })
        })
        .collect();
    let mut clause = format!("shows {total} frame(s) iris did not read");
    if !named.is_empty() {
        clause.push_str(&format!(": {}", named.join(", ")));
        if total > named.len() as i64 {
            clause.push_str(&format!(" and {} more", total - named.len() as i64));
        }
    }
    if !walked.is_empty() {
        clause.push_str(&format!("; and {walked}"));
    }
    clause
}

/// `ritual_attribution._unread_frames_have_no_url`: true when every frame the reason names is an about:blank, srcdoc or src-less one.
fn unread_frames_have_no_url(ev: &Evidence) -> bool {
    let empty = Dom { state: DomState::Unread, frames: Vec::new(), total: 0, truncated: None, closed: None };
    let dom = ev.dom.as_ref().unwrap_or(&empty);
    let frames: Vec<&Value> = dom.frames.iter().filter(|f| matches!(f, Value::Dict(_))).collect();
    if frames.is_empty() {
        return dom.truncated.is_some_and(|c| c != 0) || !closed::clause(dom.closed.as_ref()).is_empty();
    }
    frames.iter().all(|f| f.get("urlless") == Some(&Value::Bool(true)))
}

/// `ritual_attribution._frames_dominate`: do the frames iris did not read dominate this page's viewport? True only for a SURVEY that was taken whose
/// union share reached the threshold.
fn frames_dominate(ev: &Evidence) -> bool {
    ev.frames.as_ref().is_some_and(|r| matches!(r, Value::Dict(_)) && r.get("measured") == Some(&Value::Bool(true)) && r.get("dominates") == Some(&Value::Bool(true)))
}

/// `ritual_attribution._frames_note`: the parenthesised sentence a `pass` carries about the frames iris did not read, or "".
fn frames_note(ev: &Evidence) -> String {
    let said = ev.frames.as_ref().map(crate::frames::clause).unwrap_or_default();
    if said.is_empty() { String::new() } else { format!(" ({said})") }
}

fn is_blank(png: &[u8]) -> bool {
    png.is_empty() || png.len() <= BLANK_MAX_BYTES
}

fn verdict(v: &str, reason: String) -> Value {
    Value::Dict(vec![("verdict".to_string(), Value::Str(v.to_string())), ("reason".to_string(), Value::Str(reason))])
}

fn with_arm(mut v: Value, arm: &str) -> Value {
    v.insert("arm", Value::Str(arm.to_string()));
    v
}

fn network_blind(ev: &Evidence) -> bool {
    ev.network.as_ref().is_some_and(|n| n.state == "unverified:network" || n.dropped != 0)
}

fn network_blind_reason(ev: &Evidence) -> String {
    let net = ev.network.as_ref().expect("a blind network is a network");
    let mut said = text::printable(&net.reason, None).into_string();
    if said.is_empty() {
        said = "iris could not read the network".to_string();
    }
    if net.dropped != 0 {
        said = format!(
            "{} CDP event(s) were dropped from iris's buffer (the cap was hit), so iris cannot say the network was clean, and the console collector reads the same buffer, so it cannot say the console was clean either",
            net.dropped
        );
    }
    let mut out = format!("{said}; this is not a pass");
    if !ev.console_errors.is_empty() {
        out.push_str(&format!(
            ". iris did read {} console error(s) before the loss, which is a floor and not a total: {}",
            ev.console_errors.len(),
            text::printable(&ev.console_errors[0], Some(120)).as_str()
        ));
    }
    out
}

fn console_reason(ev: &Evidence) -> String {
    const MAX_HOSTS: usize = 4;
    let total = ev.console_errors.len();
    let first = console::bound(&ev.console_errors[0]);
    let plain = || format!("{total} console error(s): {first}");
    if ev.console_events.is_empty() || ev.console_events.len() != total {
        return plain();
    }
    let third: Vec<&Event> = ev.console_events.iter().filter(|e| e.third_party == Some(true)).collect();
    let own: Vec<&Event> = ev.console_events.iter().filter(|e| e.third_party == Some(false)).collect();
    if third.is_empty() {
        return plain();
    }
    let mut hosts: Vec<String> = Vec::new();
    for e in &third {
        if let Some(h) = e.url.as_deref().and_then(|u| netwatch::origin_of(u).1) {
            if !hosts.contains(&h) {
                hosts.push(h);
            }
        }
    }
    let mut named = hosts.iter().take(MAX_HOSTS).cloned().collect::<Vec<_>>().join(", ");
    if hosts.len() > MAX_HOSTS {
        named.push_str(&format!(" and {} more host(s)", hosts.len() - MAX_HOSTS));
    }
    if own.is_empty() && third.len() == total {
        return format!("{total} console error(s), and NOT ONE of them came from the page's own origin: every one was thrown by code from {named}. The page did throw, so iris reports it; whether a third party's script throwing is this page's problem is the caller's judgement, not iris's: {first}");
    }
    format!("{total} console error(s): {} from the page's own origin, {} thrown by code from {named}: {first}", own.len(), third.len())
}

/// `ritual_attribution.unmeasured_clauses`: an opted-in check that measured nothing.
fn unmeasured_clauses(ev: &Evidence) -> Vec<String> {
    let mut out = Vec::new();
    if ev.contrast_arms {
        match &ev.contrast {
            None if ev.device_blind.is_some() => out.push(format!("contrast was asked for and iris did not measure it: {}", ev.device_blind.as_deref().unwrap_or(""))),
            None => out.push("contrast was asked for and iris could not run the measurement at all".to_string()),
            Some(c) if matches!(c, Value::Dict(_)) && !crate::ax::truthy(c.get("measured")) && count(c.get("candidates")) > 0 => {
                let mut why = String::new();
                if let Some(Value::List(nodes)) = c.get("unmeasured_nodes") {
                    for node in nodes.iter().take(2) {
                        if let Some(w) = node.get("why").filter(|w| crate::ax::truthy(Some(w))) {
                            why.push_str(&format!("; {}", text::printable(&pyrepr::str_of(w), Some(120)).as_str()));
                        }
                    }
                }
                out.push(format!(
                    "contrast was asked for and iris measured nothing: {} text node(s) were candidates, {} reached the pixels and could not be measured there{why}, and {} never reached them (invisible, tiny, clipped away, or outside the capture)",
                    count(c.get("candidates")),
                    count(c.get("unmeasured")),
                    count(c.get("not_measured"))
                ));
            }
            Some(_) => {}
        }
    }
    if ev.a11y_arms && (ev.a11y.is_none() || ev.a11y.as_ref().is_some_and(|a| a.get("read") == Some(&Value::Bool(false)))) {
        out.push("accessibility was asked for and iris could not read the accessibility tree".to_string());
    }
    out
}

/// `ritual_judge.judge`'s two hover arms: `unverifiable:hover` for what iris could not see on hover. `None` when nothing is left unseen.
///
/// SPLIT, not a blanket apology. A plain :hover rule is content iris can go and look at with a real mouse move, and the visit does: `verified` is what came
/// back. What is left is what iris genuinely cannot reach: `media` (inside `@media (hover: hover)`, false on a browser launched as iris launches it, so no
/// mouse move reveals it) and `still_hidden` (iris moved the mouse there and the content stayed hidden, or it could not even aim at it). Either way it did
/// not see it.
///
/// FIRST, A BROWSER THAT REPORTS A HOVER-CAPABLE POINTER (`hover_media_matches`) IS NEVER A PASS HERE. The scan script returns before it reads a stylesheet
/// when `(hover: hover)` matches, so on such a browser `gated` is 0, nothing is visited and every other test below finds nothing: a broken dropdown passed
/// (Chrome for Testing 161 reports hover and a fine pointer where the pinned 151 reports none, 2026-12-20). The launch asks for no hover (`iris-cdp`'s
/// `NO_HOVER_BLINK_SETTINGS`) so this is not reached on a supported launch; it stays for a browser that ignores that, or a caller whose own blink settings
/// undo it, and says that hover was not examined. It reads no stylesheet, so it cannot say whether the page has hover-gated content: it says it did not look.
fn hover_arm(hover: &Value) -> Option<Value> {
    if matches!(hover.get("hover_media_matches"), Some(Value::Bool(true))) {
        return Some(verdict(
            "unverifiable:hover",
            "this browser reports a hover-capable pointer ((hover: hover) matches), which iris launches a browser without: it read no stylesheet and moved no mouse, so whether this page hides content behind hover was not examined, and a clean result here would be a guess, not a look".to_string(),
        ));
    }
    let listed = |k: &str| -> Vec<String> {
        match hover.get(k) {
            Some(Value::List(l)) => l.iter().map(pyrepr::str_of).collect(),
            _ => Vec::new(),
        }
    };
    let (media, stuck) = (listed("media"), listed("still_hidden"));
    let verified = hover.get("verified").filter(|v| !matches!(v, Value::Null));
    if !media.is_empty() || !stuck.is_empty() || (crate::ax::truthy(hover.get("gated")) && verified.is_none()) {
        let Some(Value::List(verified)) = verified else {
            // `verified is None` means the visit never ran: the pre-IR-08 shape, which stays an apology rather than being read as "nothing left"
            let samples = listed("samples").join(", ");
            return Some(verdict(
                "unverifiable:hover",
                format!(
                    "{} selector(s) reveal content that is invisible at rest and only reachable on hover, and iris did not visit them{}",
                    count(hover.get("gated")),
                    if samples.is_empty() { String::new() } else { format!(": {samples}") }
                ),
            ));
        };
        let mut bits: Vec<String> = Vec::new();
        if !media.is_empty() {
            bits.push(format!(
                "{} inside @media (hover: hover), which is false on this binary, so no mouse move can reveal it ({})",
                media.len(),
                media.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        // Said per CAUSE: only `stayed-hidden` is a mouse move that happened and did not reveal.
        let why = hover.get("why");
        let (mut groups, mut order): (Vec<(String, Vec<String>)>, Vec<String>) = (Vec::new(), Vec::new());
        for sel in &stuck {
            let cause = match why.and_then(|w| w.get(sel)) {
                Some(c) if crate::ax::truthy(Some(c)) => pyrepr::str_of(c),
                _ => "stayed-hidden".to_string(),
            };
            match groups.iter_mut().find(|(c, _)| *c == cause) {
                Some(g) => g.1.push(sel.clone()),
                None => {
                    order.push(cause.clone());
                    groups.push((cause, vec![sel.clone()]));
                }
            }
        }
        for cause in order {
            let sels = &groups.iter().find(|(c, _)| *c == cause).expect("grouped").1;
            bits.push(format!("{} {} ({})", sels.len(), crate::hover::why_sentence(&cause), sels.iter().take(3).cloned().collect::<Vec<_>>().join(", ")));
        }
        return Some(verdict(
            "unverifiable:hover",
            format!("iris hovered {} selector(s) and saw their content; {} remain unseen: {}", verified.len(), media.len() + stuck.len(), bits.join("; ")),
        ));
    }
    if crate::ax::truthy(hover.get("sheets_unreadable")) && !crate::ax::truthy(hover.get("sheets_read")) {
        // gated=0 over a cascade where NO stylesheet could be read is "iris did not look", not "iris looked and found nothing"
        return Some(verdict(
            "unverifiable:hover",
            format!(
                "the page's stylesheets were all unreadable ({} cross-origin or protected sheet(s), 0 read), so iris could not check for hover-gated content; a clean hover result here would be a guess, not a look",
                count(hover.get("sheets_unreadable"))
            ),
        ));
    }
    None
}

/// What an arm that asks the graduation gate came to.
enum Gate {
    Blocks,
    Advisory,
}

fn gate_of(ctx: &Ctx<'_>, name: &str) -> Result<Gate, Value> {
    match graduation::arm_blocks(ctx, name) {
        Ok(true) => Ok(Gate::Blocks),
        Ok(false) => Ok(Gate::Advisory),
        Err(e) => Err(with_arm(verdict("unverified", format!("the graduation gate refused: {}", e.0)), "unverified:not-looked")),
    }
}

/// `ritual_judge.judge` over the evidence this module reads: the verdict, its reason, its arm when it names one, and any advisory finding.
#[must_use]
pub fn judge(ctx: &Ctx<'_>, ev: &Evidence) -> Value {
    let mut advisories: Vec<(&'static str, &'static str, String)> = Vec::new();
    let out = judge_arms(ctx, ev, &mut advisories);
    if advisories.is_empty() {
        return out;
    }
    let notes: Vec<String> = advisories.iter().map(|(check, v, reason)| graduation::advisory_sentence(ctx, check, v, reason)).collect();
    let mut out = out;
    let was = out.get("reason").map_or_else(|| "None".to_string(), pyrepr::str_of);
    out.insert("advisories", Value::List(advisories.iter().map(|(c, v, r)| Value::Dict(vec![("check".into(), Value::Str((*c).to_string())), ("verdict".into(), Value::Str((*v).to_string())), ("reason".into(), Value::Str(r.clone()))])).collect()));
    out.insert("reason", Value::Str(format!("{was} ({})", notes.join("; "))));
    out
}

#[allow(clippy::too_many_lines)]
/// `ritual_attribution.ready_reason`: which condition, how long iris waited, why it reads unmet, and that the capture is not a pass; one bounded
/// clause names the first console error, when there is one (a component that throws on mount never renders the control the wait is for).
#[must_use]
pub fn ready_reason(ready: &Value, console_errors: &[String]) -> String {
    let number = |k: &str| match ready.get(k) {
        Some(Value::Float(f)) => Some(*f),
        Some(Value::Int(n)) => Some(*n as f64),
        _ => None,
    };
    let within = number("waited_s").map_or(String::new(), |w| {
        let polls = match ready.get("polls") {
            Some(Value::Int(n)) => *n,
            _ => 0,
        };
        format!(" within {w:.1}s ({polls} poll(s), deadline {:.1}s)", number("timeout_s").unwrap_or(0.0))
    });
    let said = |k: &str, limit: usize, none: &str| match ready.get(k) {
        Some(v) if crate::ax::truthy(Some(v)) => text::printable(&pyrepr::str_of(v), Some(limit)).into_string(),
        _ => text::printable(none, Some(limit)).into_string(),
    };
    let asked = text::printable(&pyrepr::str_of(ready.get("asked").unwrap_or(&Value::Null)), Some(260)).into_string();
    let clause = console_errors.first().map_or(String::new(), |first| {
        format!("; {} console error(s) were recorded and may be the cause (the first: {}), see console_errors", console_errors.len(), text::printable(&console::bound(first), Some(200)).as_str())
    });
    format!(
        "the readiness condition {asked} was not met{within}: {}. iris captured the page as it stood, and nothing in this capture is a pass: it may be a loading state, the front door or a page that never finished{clause}",
        said("reason", 400, "no reading was taken")
    )
}

fn judge_arms(ctx: &Ctx<'_>, ev: &Evidence, advisories: &mut Vec<(&'static str, &'static str, String)>) -> Value {
    // RANK 1 (`ritual_judge._judge`): something answered, but not the intended page. `preflight.check` is ok for ANY status under 500, so a renamed or
    // typo'd route reaches the page and every arm below reads its error page as fine; the status is the disconfirming evidence already collected.
    if let Some(status) = ev.status.filter(|s| *s >= 400) {
        let at = if ev.url.is_empty() { String::new() } else { format!(" ({})", iris_verdict::userinfo::mask_url(&ev.url)) };
        return verdict("fail:status", format!("server answered {status}{at}; iris did not observe the intended page"));
    }
    // THE DOCUMENT MUST STILL BE THE APP'S (directly under `fail:status`: the wrong page outranks everything measured about it). `unverified`, never a
    // `fail:`: an app is not broken because iris ended up somewhere else, and iris cannot tell a dead third party from a deliberate hand-off. The final
    // url is named too, escaped and bounded, because the page chose it. A document with no host is elsewhere too, unless it is the very one asked for.
    if let Some(fu) = ev.final_url.as_deref().filter(|f| !f.is_empty()).filter(|_| !ev.url.is_empty()) {
        if let Some(e) = crate::moved::ended_elsewhere(&ev.url, fu) {
            return with_arm(
                verdict("unverified", format!("the document ended on {}, not {}; iris photographed a different origin than the one asked for (final url {})", e.ended, e.asked, crate::moved::show_url(fu))),
                "unverified:elsewhere",
            );
        }
    }
    // `unverified:moved`, OPT-IN (`--stay`, a profile's `stay`): the same ORIGIN (the arm above did not fire) and a different PATH once the trailing slash,
    // `index.html`, the host's case and a percent-encoded spelling are normalised, so a healthy `/x` to `/x/` is not a move. `unverified`, never a `fail:`: the
    // app is not broken because the route redirected, and iris judged nothing past the move.
    if ev.stay {
        // Read from where the document LANDED, not where an `--after` flow took it
        if let Some(moved) = ev.landed_url.as_deref().or(ev.final_url.as_deref()).and_then(|fu| crate::moved::moved_between(&ev.url, fu)) {
            return with_arm(verdict("unverified", crate::moved::moved_arm_reason(&moved)), "unverified:moved");
        }
    }
    // THE WRONG PAGE OUTRANKS EVERYTHING ABOUT IT, INCLUDING ITS NETWORK. A login that bounced back leaves a page that renders, holds still, has content and throws
    // nothing; and an app that answers a failed sign-in with 401 makes the login POST an in-scope failed request, so the network arm below would call the APP broken
    // over a wrong password. `unverified`, never a `fail:`: iris cannot tell a broken login from a wrong password from an expired account.
    if let Some(login) = ev.login.as_ref().filter(|l| l.get("state").and_then(Value::as_str) != Some("signed-in")) {
        return with_arm(verdict("unverified", login.get("reason").map_or_else(String::new, pyrepr::str_of)), "unverified:login");
    }
    if ev.network.as_ref().is_some_and(|n| n.state == "fail:network") {
        return verdict("fail:network", ev.network.as_ref().map(|n| n.reason.clone()).unwrap_or_default());
    }
    // IRIS NEVER GOT TO THE STATE IT WAS ASKED ABOUT (`--after`), so every arm below would describe whatever the page happened to be showing. BELOW the network arm: a
    // request that failed is frequently the CAUSE of the control the flow could not find, and `fail:network` names the url where this can only name the step.
    if let Some(after) = ev.after.as_ref().filter(|a| a.get("state").and_then(Value::as_str) != Some("opened")) {
        return with_arm(verdict("unverified", after.get("reason").map_or_else(String::new, pyrepr::str_of)), "unverified:after");
    }
    // IRIS ANSWERED A DIALOG THE PAGE RAISED (P7-20, T-11), so everything below describes the page after that answer: position 10 of the arm
    // order, below `fail:network` and above what reads the capture. `unverified`, never a `fail:`: the evidence fits a page that was fine and
    // one iris broke by answering, and iris cannot tell which.
    let demoting: Vec<&iris_cdp::DialogRecord> = ev.dialogs.iter().flatten().filter(|d| crate::dialogs::demotes(d)).collect();
    if !demoting.is_empty() {
        return with_arm(verdict("unverified", crate::dialogs::reason(&demoting)), "unverified:dialog");
    }
    // A CONDITION THE CALLER DECLARED WAS NEVER MET, so the page iris captured may be the front door, a skeleton or a spinner: a page that renders,
    // holds still, has content and throws nothing, which every arm below would describe as though it were the route. `unverified`, never a `fail:`:
    // the evidence fits a slow app, a renamed control and a broken one. A MET condition returns nothing here, so it never lifts `unverified:unsettled`.
    if let Some(ready) = ev.ready.as_ref().filter(|r| r.get("met") != Some(&Value::Bool(true))) {
        return with_arm(verdict("unverified", ready_reason(ready, &ev.console_errors)), "unverified:not-ready");
    }
    let Some(png) = ev.png.as_deref() else {
        return with_arm(verdict("unverified", "no capture was produced; iris could not look".to_string()), "unverified:no-capture");
    };
    // IS THE FIRST MOUNT WORTH COMPARING AGAINST. A first mount that was blank, empty, noisy, unmeasured or never held still is not a baseline.
    let baseline_ok = ev.bounced
        && ev.pre_bounce_png.as_deref().is_some_and(|p| !is_blank(p))
        && ev.pre_bounce_dom != Some(DomState::Empty)
        // `None` is "not measured", never "measured clean"
        && ev.pre_bounce_console_errors.as_ref().is_some_and(Vec::is_empty)
        // `false` only, never `None`: nobody asked on a run with no settle budget, and requiring a stillness nobody measured would delete fail:remount
        && ev.pre_bounce_settled != Some(false);
    if ev.bounced && !baseline_ok {
        // A CANVAS THAT STOPPED PAINTING IS REMOUNT DEATH, with or without a baseline: "iris SAW paint and now sees none" is self-validating evidence,
        // and an unreadable canvas reads 0 on both sides and can never produce that transition.
        let dark = crate::canvas::went_dark(ev.pre_bounce_canvas.as_deref(), ev.canvas.as_deref());
        if !dark.is_empty() {
            return verdict("fail:remount", crate::canvas::dark_clause(&dark));
        }
    }
    if baseline_ok {
        let pre_err_count = ev.pre_bounce_console_errors.as_ref().map_or(0, Vec::len);
        let new_errors = ev.console_errors.len() > pre_err_count;
        let (final_blank, final_dom_empty) = (is_blank(png), ev.state() == Some(DomState::Empty));
        let dark = crate::canvas::went_dark(ev.pre_bounce_canvas.as_deref(), ev.canvas.as_deref());
        if final_blank || final_dom_empty || new_errors || !dark.is_empty() {
            let mut bits: Vec<String> = Vec::new();
            if final_blank {
                bits.push(format!("post-bounce capture is {} bytes, at or below the blank floor", png.len()));
            }
            if final_dom_empty {
                bits.push("post-bounce DOM has no content".to_string());
            }
            if new_errors {
                bits.push(format!("{} new console error(s) appeared after the bounce", ev.console_errors.len() - pre_err_count));
            }
            if !dark.is_empty() {
                bits.push(crate::canvas::dark_clause(&dark));
            }
            return verdict("fail:remount", format!("first mount was clean, but {}", bits.join("; ")));
        }
    }
    if is_blank(png) {
        let mut reason = format!("capture is {} bytes, at or below the blank floor", png.len());
        match ev.state() {
            Some(DomState::Content) => reason.push_str(" (DOM reports content despite the blank-sized capture: possible paint/capture mismatch worth a second look)"),
            Some(DomState::Empty) => reason.push_str(" (DOM also reports no content)"),
            Some(DomState::Unread) => reason.push_str(&format!(" (the DOM has no content of its own and {})", unread_frames_clause(ev))),
            None => {}
        }
        return verdict("fail:blank", reason);
    }
    if ev.state() == Some(DomState::Empty) {
        return verdict(
            "fail:blank",
            format!("capture is {} bytes, above the blank floor, but the DOM has no content (no text, no canvas/svg/img/video): the size floor alone would have missed this", png.len()),
        );
    }
    if network_blind(ev) {
        return with_arm(verdict("unverified", network_blind_reason(ev)), "unverified:network");
    }
    if !ev.console_errors.is_empty() {
        return verdict("fail:console", console_reason(ev));
    }
    if ev.settled == Some(false) {
        return with_arm(verdict("unverified", ev.settle_reason.clone().unwrap_or_else(|| "iris was asked to watch this page settle and it never did".to_string())), "unverified:unsettled");
    }
    if ev.state() == Some(DomState::Content) && ev.ink.as_ref().is_some_and(|i| num(i.get("ink")) == Some(0.0)) {
        let ink = ev.ink.as_ref().expect("checked above");
        let where_ = format!(
            "the {}x{} capture is entirely the background colour ({})",
            count(ink.get("w")),
            count(ink.get("h")),
            ink.get("bg").map_or_else(|| "None".to_string(), pyrepr::str_of)
        );
        if ev.settled == Some(true) {
            return verdict(
                "fail:invisible",
                format!("the DOM reports content, iris watched for the whole settle budget, and NOTHING is painted: {where_}. The byte floor cannot see this. If this app paints later than the budget allows, raise it; otherwise read the capture"),
            );
        }
        return with_arm(
            verdict(
                "unverified",
                format!(
                    "the DOM reports content and nothing is painted: {where_}. iris was not asked to watch this page, so it cannot tell content that is invisible from content that had not painted yet. Either give it a settle budget, or, if this app's DOM never changes after load (a static page, a CSS-only reveal), read the capture yourself: a budget cannot help there, because the watch needs a change to count"
                ),
            ),
            "unverified:invisible",
        );
    }
    if readings::images_broken(ev.images.as_ref()) {
        let reason = readings::images_reason(ev.images.as_ref().expect("broken implies a reading"));
        match gate_of(ctx, "images") {
            Ok(Gate::Blocks) => return verdict("fail:images", reason),
            Ok(Gate::Advisory) => advisories.push(("images", "fail:images", reason)),
            Err(v) => return v,
        }
    }
    if readings::overflows(ev.overflow.as_ref()) && !ev.wide_by_design {
        let reason = readings::overflow_reason(ev.overflow.as_ref().expect("overflows implies a reading"));
        if ev.settled == Some(true) {
            match gate_of(ctx, "overflow") {
                Ok(Gate::Blocks) => return verdict("fail:overflow", reason),
                Ok(Gate::Advisory) => advisories.push(("overflow", "fail:overflow", reason)),
                Err(v) => return v,
            }
        } else {
            return with_arm(
                verdict(
                    "unverified",
                    format!("{reason}. iris was NOT asked to watch this page settle, so it cannot tell a broken layout from one that is still mounting: an app mid-mount overflows constantly. Give it a settle budget and this becomes a verdict either way"),
                ),
                "unverified:overflow",
            );
        }
    } else if ev.overflow_asked && readings::overflow_unread(ev.overflow.as_ref()) && !ev.wide_by_design {
        // THE PAGE WAS LOOKED AT AND ITS HORIZONTAL GEOMETRY COULD NOT BE READ (`ritual_judge`, C-10): a `None` here (or a dict with no number in it, `readings::overflow_unread`) is a probe that failed, never a page
        // with nothing to read, and a reading that reaches no arm made a page that panned 1720px a `pass`. `wide_by_design` decides nothing here.
        return with_arm(
            verdict(
                "unverified",
                "iris could not read this page's horizontal geometry (the layout reading failed or answered nothing), so it cannot say the page does not pan sideways. Nothing else iris reads can see content that is only reachable by panning, so this is not a pass".to_string(),
            ),
            "unverified:overflow",
        );
    }
    if readings::occluded(ev.occlusion.as_ref()) {
        let reason = readings::occlusion_reason(ev.occlusion.as_ref().expect("occluded implies a reading"));
        if ev.settled == Some(true) {
            match gate_of(ctx, "occluded") {
                Ok(Gate::Blocks) => return verdict("fail:occluded", reason),
                Ok(Gate::Advisory) => advisories.push(("occluded", "fail:occluded", reason)),
                Err(v) => return v,
            }
        } else {
            return with_arm(
                verdict(
                    "unverified",
                    format!("{reason}. iris was NOT asked to watch this page settle, so it cannot tell a cover that is part of the app from a loading overlay that was about to go away. Give it a settle budget and this becomes a verdict either way"),
                ),
                "unverified:occluded",
            );
        }
    }
    if readings::a11y_failing(ev.a11y.as_ref()) && ev.a11y_arms {
        let reason = readings::a11y_reason(ev.a11y.as_ref().expect("failing implies a reading"));
        if ev.settled == Some(true) {
            match gate_of(ctx, "unlabeled") {
                Ok(Gate::Blocks) => return verdict("fail:unlabeled", reason),
                Ok(Gate::Advisory) => advisories.push(("unlabeled", "fail:unlabeled", reason)),
                Err(v) => return v,
            }
        } else {
            return with_arm(
                verdict(
                    "unverified",
                    format!("{reason}. iris was NOT asked to watch this page settle, so it cannot tell a control that has no name from one whose JS has not labelled it yet: measured, a hydrating fixture reads 1 finding at 0.2s and 0 at 1.2s. Give it a settle budget and this becomes a verdict either way"),
                ),
                "unverified:unlabeled",
            );
        }
    }
    if contrast::failing(ev.contrast.as_ref()) && ev.contrast_arms {
        let reason = contrast::reason(ev.contrast.as_ref().expect("failing implies a reading"));
        match gate_of(ctx, "contrast") {
            Ok(Gate::Blocks) => return verdict("fail:contrast", reason),
            Ok(Gate::Advisory) => advisories.push(("contrast", "fail:contrast", reason)),
            Err(v) => return v,
        }
    }
    if ev.state() == Some(DomState::Unread) {
        // THE CONTENT IS IN A SCOPE IRIS DID NOT READ. The page has nothing of its own and at least one shown frame, or a walk that gave up, or a
        // closed root it could not read: the walker that decides "has content" never entered the only place content can be. Everything above has
        // had its say, so no observed failure is being suppressed; `unverified`, never a pass.
        return with_arm(
            verdict(
                "unverified",
                format!(
                    "the page has no content of its own and {}, so iris cannot say what the page shows; read the capture{}",
                    unread_frames_clause(ev),
                    if unread_frames_have_no_url(ev) { "" } else { ", or point iris at the frame's own url" }
                ),
            ),
            "unverified:unread",
        );
    }
    if frames_dominate(ev) {
        // THE PAGE HAS CONTENT OF ITS OWN AND THE FRAMES IRIS DID NOT READ DOMINATE THE VIEWPORT (the owner's ruling): the same arm as the frames-only page,
        // for the same reason. A tracker or a small embed never reaches here, and below the threshold the `pass` stands and names them.
        return with_arm(verdict("unverified", crate::frames::dominance_reason(ev.frames.as_ref().expect("dominate implies a reading"))), "unverified:unread");
    }
    let asked_and_blind = unmeasured_clauses(ev);
    let moved = readings::occlusion_moved_clause(ev.occlusion.as_ref());
    let unreached = readings::occlusion_unreached_clause(ev.occlusion.as_ref());
    if !moved.is_empty() || !unreached.is_empty() {
        let mut clauses = asked_and_blind;
        clauses.extend([moved, unreached].into_iter().filter(|c| !c.is_empty()));
        return with_arm(verdict("unverified", format!("{}, so this is not a pass; the reading is under the `occlusion` key", clauses.join("; and "))), "unverified:unmeasured");
    }
    if !asked_and_blind.is_empty() {
        return with_arm(verdict("unverified", format!("{}, so this is not a pass; the reading is under the `contrast` and `a11y` keys", asked_and_blind.join("; and "))), "unverified:unmeasured");
    }
    if ev.bounced && ev.pre_bounce_settled == Some(false) {
        // NO BASELINE, SO NO "SURVIVED BOUNCE": everything above has had its say, so nothing observed is suppressed; what is left is a comparison whose
        // BEFORE side iris was asked to watch and never saw hold still. The dark-canvas check above needs no baseline, and it runs before this.
        return with_arm(
            verdict(
                "unverified",
                "the first mount never held still within the settle budget, so iris has no baseline to compare the post-bounce state against and cannot say whether the bounce changed anything; raise the budget for this route".to_string(),
            ),
            "unverified:no-baseline",
        );
    }
    if let Some(arm) = ev.hover.as_ref().and_then(hover_arm) {
        return arm;
    }
    // A PASS OVER A CAPPED HOVER CHECK IS STATED, NEVER SILENT: a selector with more targets than the visit may go to is checked on a spread sample, and a
    // broken reveal outside it passes.
    let hover_note = match ev.hover.as_ref().and_then(|h| h.get("sampled")) {
        Some(Value::Dict(items)) if !items.is_empty() => {
            let named = items
                .iter()
                .take(3)
                .map(|(sel, v)| match v {
                    Value::List(l) if l.len() == 2 => format!("{sel}: {} of {}", count(l.first()), count(l.get(1))),
                    _ => format!("{sel}: ? of ?"),
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!(" ({} hover selector(s) checked on a sample, not on every target: {named})", items.len())
        }
        _ => String::new(),
    };
    let mut cut_notes = String::new();
    let contrast_note = if ev.contrast_arms { contrast::truncation_note(ev.contrast.as_ref()) } else { String::new() };
    for note in [readings::occlusion_truncation_note(ev.occlusion.as_ref()), readings::occlusion_partial_note(ev.occlusion.as_ref()), contrast_note] {
        if !note.is_empty() {
            cut_notes.push_str(&format!(" ({note})"));
        }
    }
    // A PASS THAT READ CLOSED SHADOW ROOTS SAYS WHAT ELSE DID NOT (P7-27): contrast, overflow, offscreen, images and occlusion are open-roots-only.
    let closed_note = match ev.dom.as_ref().and_then(|d| d.closed.as_ref()).filter(|c| crate::ax::truthy(c.get("read"))) {
        Some(c) => format!(" ({} closed shadow root(s) were read for content; contrast, overflow, offscreen, images and occlusion do not look inside one)", count(c.get("read"))),
        None => String::new(),
    };
    // A WAIVED FAILURE MUST REACH THE SENTENCE A READER ACTUALLY QUOTES (between the hover note and the cut-short notes, as `_judge` orders them)
    let excused_note = ev.network.as_ref().map_or_else(String::new, |n| netwatch::excused_note(&n.excused));
    verdict("pass", format!("rendered, console clean{}{hover_note}{excused_note}{cut_notes}{closed_note}{}", crate::canvas::note(ev.canvases.as_ref(), ev.bounced, ev.canvas.as_deref()), frames_note(ev)))
}


// ---------------------------------------------------------------------------------------------------------------- the frame count and the closed roots

/// How many frames sit below the top one in `Page.getFrameTree`, whatever element owns them and whatever shadow root that element hides in
/// (`frames._tree_children` / `survey`: any child frame is a frame the page carries). `None`: the browser could not be asked, or named no top
/// frame (the Python's `measured: False`), which is never read as "no frame".
pub fn frames_in_tree(b: &Browser, page: &Page) -> Option<usize> {
    let tree = b.call(Some(&page.session), "Page.getFrameTree", codec::dict(vec![]), Deadline::after(Duration::from_secs(15))).ok()?;
    let top = tree.get("frameTree")?;
    top.get("frame").and_then(|f| f.get("id")).and_then(Value::as_str).filter(|id| !id.is_empty())?;
    let kids = |n: &Value| match n.get("childFrames") {
        Some(Value::List(l)) => l.iter().filter(|c| matches!(c, Value::Dict(_))).cloned().collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    // counted without recursion: a hostile page nests frames as deep as the browser lets it
    let (mut total, mut stack) = (0, kids(top));
    while let Some(node) = stack.pop() {
        total += 1;
        stack.extend(kids(&node));
    }
    Some(total)
}

/// `ritual_capture._dom_reading`: the tri-state a content-predicate answer means. A browser that answers something this function does not recognise
/// reads as it always did: truthy is content, falsy is none.
pub(crate) fn dom_of(value: &Value) -> Dom {
    if let Some(Value::List(unread)) = value.get("unread").filter(|_| matches!(value, Value::Dict(_))) {
        let total = match value.get("total") {
            Some(Value::Int(n)) if *n >= 1 => *n,
            _ => unread.len() as i64,
        };
        let truncated = match value.get("truncated") {
            Some(Value::Int(n)) if *n >= 1 => Some(*n),
            _ => None,
        };
        return Dom { state: DomState::Unread, frames: unread.clone(), total, truncated, closed: None };
    }
    Dom { state: if crate::ax::truthy(Some(value)) { DomState::Content } else { DomState::Empty }, frames: Vec::new(), total: 0, truncated: None, closed: None }
}

/// `ritual_capture.dom_content_reading`: the content predicate and what it did not read. `None`: the page could not be asked.
///
/// CLOSED SHADOW ROOTS (P7-27) are asked about only when the page's own reading found nothing: `DOM.getDocument` costs up to a second on a huge page,
/// and a page with content of its own is not blank whatever else it holds. When nothing was found, the roots are discovered through CDP, read with the
/// same walker, and the answer is the walker's over the page and every root; a root that could not be read keeps the answer `Unread` and never `Empty`.
///
/// # Errors
/// The probe could not be asked, or a dialog was open while the closed roots were read: the Python's `BrowserError` and `DialogOpen`, which the
/// reading never swallows (a page iris could not ask is not a page with nothing on it).
pub(crate) fn dom_reading(b: &Browser, page: &Page) -> Result<Dom, CdpError> {
    let reading = dom_of(&closed::probe_top(b, page, &scripts::dom_content(), 15.0)?);
    if reading.state == DomState::Content {
        return Ok(reading);
    }
    read_closed_roots(b, page, reading)
}

/// `ritual_capture._read_closed_roots`: `reading` (nothing found in the open DOM) re-taken with the page's closed roots in scope.
fn read_closed_roots(b: &Browser, page: &Page, mut reading: Dom) -> Result<Dom, CdpError> {
    let mut roots = closed::discover(b, page);
    if roots.found == Some(0) && roots.blind.is_none() {
        roots.release(b, page);
        return Ok(reading);
    }
    let mut won: Option<Dom> = None;
    if !roots.object_ids.is_empty() {
        match closed::evaluate_with(b, page, &scripts::dom_content(), Some(&roots), 15.0) {
            Err(e @ iris_cdp::CdpError::DialogOpen { .. }) => {
                roots.release(b, page);
                return Err(e);
            }
            Err(e) => roots.mark_unreadable(&format!("the read threw: {}", e.to_string().lines().next().unwrap_or("").chars().take(160).collect::<String>())),
            Ok(v) => {
                let mut again = dom_of(&v);
                if again.state == DomState::Content {
                    again.closed = Some(roots.summary());
                    won = Some(again);
                } else {
                    reading = again;
                }
            }
        }
    }
    let summary = roots.summary();
    let readable = roots.readable();
    roots.release(b, page);
    if let Some(w) = won {
        return Ok(w);
    }
    if readable {
        // Every root there is was read and none held anything: empty stays empty.
        reading.closed = Some(summary);
        return Ok(reading);
    }
    let (frames, total) = if reading.state == DomState::Unread { (reading.frames, reading.total) } else { (Vec::new(), 0) };
    Ok(Dom { state: DomState::Unread, frames, total, truncated: reading.truncated, closed: Some(summary) })
}

// ---------------------------------------------------------------------------------------------------------------- the readings of one run

/// Everything one run read, before it is judged.
pub struct Run {
    pub ev: Evidence,
    pub watched: Watched,
    pub watched_total: f64,
    pub final_url: Option<String>,
    pub offscreen: Option<Value>,
    pub clipping: Value,
    pub hover: Value,
    pub console_events: Vec<Event>,
    pub blackholed: (Vec<netwatch::BlackholedHost>, i64),
}

fn failed_text(e: &CdpError, budget: Duration) -> String {
    crate::oneshot::failure_text(e, budget)
}

/// `_shoot_bracketed`: `(png, pre, post)`: a capture and the contrast harvest taken just before and just after it. A harvest that could not run is
/// `None`; a capture the browser would not take is the Python's `BrowserError` (`b.screenshot()` raises), so the run is `unverified:not-looked`.
///
/// # Errors
/// `Page.captureScreenshot` failed or answered no image.
fn capture(b: &Browser, page: &Page, survey: Option<&mut crate::frames::Survey>) -> Result<(Option<Vec<u8>>, Option<Value>, Option<Value>), CdpError> {
    capture_with(b, page, survey, &|| {})
}

/// [`capture`] with `between` run after the contrast harvest and before the screenshot: the instant the survey taken just before it can go stale. Production
/// passes nothing; the real-browser test of the survey/capture race mounts a frame there (`tests/survey_race_real.rs`), the one way to land it in that
/// window every time.
///
/// # Errors
/// As [`capture`].
pub fn capture_with(b: &Browser, page: &Page, mut survey: Option<&mut crate::frames::Survey>, between: &dyn Fn()) -> Result<(Option<Vec<u8>>, Option<Value>, Option<Value>), CdpError> {
    let pre = contrast::harvest(b, page, 30.0, survey.as_deref_mut());
    between();
    let png = visual::screenshot(b, page, 30.0)?;
    let post = contrast::harvest(b, page, 30.0, survey.as_deref_mut());
    // THE SURVEY AFTER THE CAPTURE (P8-30, stricter than the frozen Python): a frame that mounted between the survey and the screenshot is in the
    // picture, so the capture is judged with the survey that sees it (`Survey::after_capture`). Never fails: a survey that could not be taken says so.
    // NOT WHEN THE FIRST SURVEY COULD NOT BE TAKEN: its reading already says `iris could not survey the page's frames (why)`, so a pass over it is not
    // silent, and asking a browser that would not answer once costs another full timeout and rewords the reason (`si-never-answers-frame-survey-shoot`).
    if let Some(sv) = survey.filter(|sv| sv.measured) {
        sv.after_capture(crate::frames::survey(b, page));
    }
    Ok((Some(png), pre, post))
}

/// The readings of `_verify`, in its order, after the navigation and the settle watch: the capture bracketed by the contrast harvest, the ink,
/// the overflow, the images, the content predicate, the clipping reading, the zero-ink re-capture, the contrast, the accessibility tree, the
/// offscreen and occlusion sweeps, and the console and the network from the mark armed before the navigation.
///
/// # Errors
/// The browser could not answer a read the Python does not guard (`BrowserError`): the content predicate's probe or the stylesheet read of the hover
/// gate. The run is then `unverified:not-looked` ("browser failed during capture"), exactly as `cli._run_browser` words it.
#[allow(clippy::too_many_lines)]
pub fn collect_run(b: &Browser, page: &Page, url: &str, opts: &Options, _mark: iris_cdp::Cursor, watched: Watched, ready: Option<Value>, bounce: Option<Pre>) -> Result<Run, CdpError> {
    // THE FRAMES OF THE PAGE AS IT IS ABOUT TO BE PHOTOGRAPHED (P6-30): which iris can read, which it cannot, and how much of the viewport the unread
    // ones cover. Taken once here and handed to the readings below; each reading says which frames it failed on, and the `frames` reading is built
    // from the survey after the last of them. Never fails.
    let mut survey = crate::frames::survey(b, page);
    let (mut png, mut pre, mut post) = capture(b, page, Some(&mut survey))?;
    let mut ink = png.as_deref().and_then(|p| visual::ink(b, page, p, 20.0));
    let overflow = readings::overflow_read(b, page, Some(opts.window.0), Some(&mut survey));
    let images = readings::images_read(b, page, url, consts::NETWORK_DEFAULT_POLICY, &opts.hosts, readings::IMAGE_RECHECK_SECONDS);
    // a probe iris could not ask is the Python's `BrowserError`: the run is `unverified:not-looked`, never a page with nothing on it
    let dom = Some(dom_reading(b, page)?);
    let clipping = clipping::read(b, page, overflow.as_ref(), 20.0);
    // A ZERO-INK CAPTURE IS NOT THE LAST WORD while the budget has time in it: wait, photograph again, and let a frame that PAINTED replace it.
    let (budget, _refusal) = settle::settle_budget(opts.settle);
    let mut watched_total = watched.watched;
    if budget > 0.0 && dom.as_ref().is_some_and(|d| d.state == DomState::Content) && ink.as_ref().is_some_and(|i| num(i.get("ink")) == Some(0.0)) {
        let spare = (budget - watched.watched).max(0.0);
        let deadline = Instant::now() + Duration::from_secs_f64(spare);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_secs_f64((budget / 20.0).clamp(0.05, 0.25)));
            // THE FRAME LEDGER BELONGS TO THE VERDICT, NOT TO A CAPTURE (P6-30 review round 2): `inherit` carries what the earlier survey learned (a
            // frame a check failed on, or never got to) into this one, or an `unverified:unread` comes out `pass`.
            let earlier = std::mem::replace(&mut survey, crate::frames::survey(b, page));
            let (later, later_pre, later_post) = capture(b, page, Some(&mut survey))?;
            let reading = later.as_deref().and_then(|p| visual::ink(b, page, p, 20.0));
            let painted = reading.as_ref().is_some_and(|r| num(r.get("ink")).is_some_and(|i| i > 0.0));
            survey.inherit(&earlier, painted);
            if painted {
                png = later;
                ink = reading;
                pre = later_pre;
                post = later_post;
                break;
            }
            if reading.is_some() {
                ink = reading;
            }
        }
        watched_total = (((watched.watched + spare) * 100.0).round()) / 100.0;
    }
    let contrast_reading = match (&pre, &post, png.as_deref()) {
        (Some(_), Some(_), Some(p)) => contrast::read(b, page, p, opts.window, 30.0, pre.as_ref(), post.clone()),
        _ => None,
    };
    let mut device_blind: Option<String> = None;
    if contrast_reading.is_none() && b.emulated().device.is_some() && crate::emulation::page_scale(b, page).is_none() {
        // UNDER A DEVICE THE RECTS ARE MAPPED THROUGH THE BROWSER'S PAGE SCALE (P6-28), and this one could not be read: the reading is withheld rather than made
        // at a scale of 1.0 (a failing node vanished that way), and the device block says contrast was skipped.
        let why = "the device's page scale could not be read, so the text rects could not be mapped onto the picture and nothing was measured at a guessed scale";
        crate::emulation::skip(b, "contrast", why);
        device_blind = Some(why.to_string());
    }
    let a11y = if opts.a11y_arms { readings::a11y_read(b, page, 20.0) } else { Some(readings::a11y_not_read()) };
    // THE CONSOLE IS READ HERE, BEFORE THE HOVER VISIT (`ritual_verify.py`: `collect_console_events` then `render_console`, then `hover_visit`). The visit
    // moves a real mouse over the page, and a handler that throws on `mouseover` (or a `mousemove` listener that logs) would otherwise become the PAGE's
    // console error: a `pass` read `fail:console`, and under `--bounce` `fail:remount`, for something iris's own pointer raised. The evidence buffer only
    // grows, so the network read after the visit sees the same `dropped` as one taken here would.
    // what a sign-in or an `--after` flow typed comes out of the page's words BEFORE the judge quotes them
    let typed = b.page_secrets();
    let held: Vec<&str> = typed.iter().map(String::as_str).collect();
    let (console_events, console_errors) = {
        let (kept, _dropped) = b.evidence();
        let events: Vec<&iris_cdp::log::EventData> = kept.iter().map(AsRef::as_ref).collect();
        let mut console_events = console::collect_events(&events, Some(url));
        // the count and whose code threw do not move
        for e in &mut console_events {
            e.text = console::scrub_line(&e.text, &held);
            e.url = e.url.as_deref().map(|u| b.page_text(u));
        }
        let console_errors = console::render(&console_events);
        (console_events, console_errors)
    };
    // THE HOVER VISIT, after the capture and the readings that must see the page at rest (contrast and a11y), and before the census and the sweeps:
    // it opens menus with a real mouse and parks the pointer off the page afterwards (R-04). The static read of the stylesheets comes first; a
    // reading that is not a dict is never a page with nothing hover-gated.
    // `hover_visit(b, hover_gated(b))`: a probe that throws is the Python's `BrowserError`; an answer that is not a mapping is visited as an empty gathering
    let gated = crate::hover::gated(b, page)?.unwrap_or_else(|| Value::Dict(Vec::new()));
    // NO STOP ON `@media (hover: hover)` (coordinator decision, P8-30): the Python makes none, and an exit 70 here would be an answer the Python never
    // gives. The script returns early with `gated: 0` on a browser whose media query matches, so nothing is gated and nothing is visited; the frozen Python
    // had no browser that did that (the shipped binary reported `(hover: none)`), but Chrome for Testing 161 does, so the launch asks for no hover
    // (`iris-cdp`'s `NO_HOVER_BLINK_SETTINGS`) and `hover_arm` judges a reading that still says `hover_media_matches` as `unverifiable:hover`, never a pass.
    let hover = crate::hover::visit(b, page, &gated);
    // THE NETWORK AND WHAT IRIS'S OWN RESOLVER RULE KILLED are read AFTER the visit and BEFORE the offscreen and occlusion sweeps (`_netwatch.collect`, then
    // `_netwatch.blackholed`, then `current_url`, the canvas census, `_offscreen.read`, `_occlusion.read`): a request only the occlusion sweep's scroll
    // triggers (a lazy image) is not the page's own and is not counted. The evidence buffer, `Browser._events`: the first 4000 events since the arm (a flood
    // loses its NEWEST, as the Python's buffer does) and the count of what the cap turned away; the ring log the other readers share loses its oldest and
    // would say a different thing about the same flood.
    let (network, blackholed) = {
        let (kept, dropped) = b.evidence();
        let events: Vec<&iris_cdp::log::EventData> = kept.iter().map(AsRef::as_ref).collect();
        let network = netwatch::collect(&events, dropped, url, consts::NETWORK_DEFAULT_POLICY, &opts.optional_requests, &opts.hosts, &[]);
        let blackholed = if opts.blackhole { netwatch::blackholed(&events, url, &opts.hosts) } else { (Vec::new(), 0) };
        (network, blackholed)
    };
    // WHERE THE DOCUMENT ENDED, read AFTER the settle and the capture, so it is the origin of the document actually photographed, not of an
    // intermediate hop (`current_url`). A probe iris could not run leaves it `None` and the elsewhere arm does not fire: it never manufactures a mismatch.
    let final_url = closed::probe_top(b, page, "JSON.stringify(location.href)", 15.0).ok().and_then(|v| match v {
        Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).ok().and_then(|u| u.as_str().map(str::to_string)),
        _ => None,
    });
    // THE CENSUS, on every route: what stops a `pass` being silent about a canvas nobody re-tested. Read before the sweeps that move the page.
    // confirm_canvas, not canvas_paint: a canvas that clears and redraws every frame reads 0 between frames, and one such sample is not a scene that died
    let canvas = bounce.as_ref().and_then(|p| crate::canvas::confirm(b, page, p.canvas.as_deref(), 10, 0.25));
    // THE PRE-BOUNCE CENSUS WINS WHEN THERE IS ONE (it describes the page iris actually checked), merged with the one read now
    let canvases = crate::canvas::merge(bounce.as_ref().and_then(|p| p.census.clone()), crate::canvas::census(b, page, None));
    let canvases = if dom.as_ref().and_then(|d| d.closed.as_ref()).is_some_and(|c| crate::ax::truthy(c.get("read"))) {
        crate::canvas::merge(canvases, crate::canvas::census_with_roots(b, page))
    } else {
        canvases
    };
    let offscreen = readings::offscreen_read(b, page, 20.0);
    let occlusion = readings::occlusion_read(b, page, 20.0, Some(&mut survey));
    // A FRAME THE ACCESSIBILITY READ COULD NOT TAKE IS UNREAD TOO, whatever the other checks did with it.
    let unread_ids: Vec<String> = match a11y.as_ref().and_then(|a| a.get("unread_ids")) {
        Some(Value::List(l)) => l.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    };
    survey.note_unread_ids(&unread_ids, "a11y");
    let frames_reading = survey.reading();
    // EVERY DIALOG IRIS ANSWERED SINCE THE LAST BOUNDARY (`_dialogs_of`), read here, after the capture and the readings: one raised by any of them
    // changed something iris read, so it is evidence. The log keeps the newest 50.
    let (dialogs, _total) = b.dialog_log();
    let (overflow, contrast_reading, occlusion, offscreen) = (element_words(overflow, &held), element_words(contrast_reading, &held), element_words(occlusion, &held), element_words(offscreen, &held));
    let ev = Evidence {
        url: url.to_string(),
        png,
        console_errors,
        console_events: console_events.clone(),
        network: Some(network),
        dom,
        frames: Some(frames_reading),
        canvases,
        hover: Some(hover.clone()),
        settled: watched.settled,
        settle_reason: watched.why.clone(),
        ink,
        images,
        overflow,
        overflow_asked: true,
        device_blind,
        wide_by_design: opts.wide_by_design,
        stay: opts.stay,
        occlusion,
        contrast: contrast_reading,
        contrast_arms: opts.contrast_arms,
        a11y,
        a11y_arms: opts.a11y_arms,
        dialogs: Some(dialogs),
        status: None,
        final_url: final_url.clone(),
        ready,
        bounced: bounce.is_some(),
        pre_bounce_png: bounce.as_ref().and_then(|p| p.png.clone()),
        pre_bounce_dom: bounce.as_ref().and_then(|p| p.dom),
        pre_bounce_console_errors: bounce.as_ref().and_then(|p| p.console_errors.clone()),
        pre_bounce_settled: bounce.as_ref().and_then(|p| p.settled),
        pre_bounce_canvas: bounce.as_ref().and_then(|p| p.canvas.clone()),
        canvas,
        login: None,
        after: None,
        landed_url: None,
    };
    Ok(Run { ev, watched, watched_total, final_url, offscreen, clipping, hover, console_events, blackholed })
}

/// The `text` a capture reading quotes of an element is the page's own words: without the values typed on this browser, leading runs of them included. Its name, which a caller acts
/// on, stands.
fn element_words(reading: Option<Value>, held: &[&str]) -> Option<Value> {
    fn walk(v: &Value, held: &[&str]) -> Value {
        match v {
            Value::Dict(items) => Value::Dict(items.iter().map(|(k, x)| (k.clone(), match x {
                Value::Str(s) if k == "text" => Value::Str(withhold::scrub_page(s, held)),
                _ => walk(x, held),
            })).collect()),
            Value::List(rows) => Value::List(rows.iter().map(|x| walk(x, held)).collect()),
            other => other.clone(),
        }
    }
    if held.is_empty() {
        return reading;
    }
    reading.map(|r| walk(&r, held))
}

// ---------------------------------------------------------------------------------------------------------------- the proof's verify

fn not_looked(url: &str, reason: String) -> Value {
    let mut v = with_arm(verdict("unverified", reason), "unverified:not-looked");
    v.insert("url", Value::Str(url.to_string()));
    v
}

/// One page through the page-checks verify, for the planted proof and `graduation record`. Never panics and never returns a pass for a page it
/// could not look at: the answer is the result dict (`verdict`, `reason`, `arm`, the readings it took, `advisories` when an arm reported one).
///
/// `gate_dir` is where the planted pages live: [`checks::gate`] rewrites a `fail:` whose proof is gone.
pub fn verify_page(ctx: &Ctx<'_>, gate_dir: &std::path::Path, b: &Browser, page: &Page, url: &str, opts: &Options) -> Value {
    let mut out = verify_inner(ctx, b, page, url, opts);
    iris_verdict::arms::stamp(&mut out);
    checks::gate(&mut out, gate_dir);
    out
}

/// `preflight.check(url)` as `_verify` asks it, with the sandbox rules a shoot applies (P8-32 round 2, review 5): a URL on the shared remote host's name that no
/// declared sandbox claims is REFUSED (`sandbox refused: ...`) and never dialled, and one a sandbox claims is probed through its pinned loopback forward.
/// The plain `preflight::check` that this used to call resolved the REAL remote host for the first and trusted the system store for the second. The flag says
/// whether a sandbox claims the URL: the browser a proof builds has no resolver rule and no key pin, so it must not be pointed at such a URL.
///
/// # Errors
/// The `ValueError` the Python's `urlparse` raises for a target it cannot parse.
pub fn page_preflight(ctx: &Ctx<'_>, url: &str) -> Result<(preflight::Preflight, bool), crate::pyurl::ValueError> {
    let config = iris_state::dirs::config_dir(iris_state::dirs::Platform::current(), ctx.env).unwrap_or_default();
    let file = iris_os::path::separated(&config, "sandboxes.json");
    let claimed = matches!(sandbox::for_url(&iris_session::chromeurl::unwrapped(url), None, &file), Ok(Some(_)));
    sandbox::preflight(url, preflight::TIMEOUT, None, &file).map(|pf| (pf, claimed))
}

fn verify_inner(ctx: &Ctx<'_>, b: &Browser, page: &Page, url: &str, opts: &Options) -> Value {
    // THE PREFLIGHT first, as `_verify` asks it: nothing is navigated at a target that does not answer.
    let (pf, claimed) = match page_preflight(ctx, url) {
        Ok(p) => p,
        Err(e) => return not_looked(url, format!("the target could not be parsed: {}", e.0)),
    };
    if claimed {
        return not_looked(url, "this URL is a sandbox's origin, and a proof browser applies neither the sandbox's resolver rule nor its key pin, so it would load the real remote host: use `iris shoot` for a sandbox URL".to_string());
    }
    if let Some((v, arm, reason)) = crate::result::judge_early(&pf, url, None) {
        let mut out = verdict(v, reason);
        if let Some(a) = arm {
            out.insert("arm", Value::Str(a.to_string()));
        }
        out.insert("url", Value::Str(url.to_string()));
        out.insert("preflight", pf.to_value());
        return out;
    }
    // THE NETWORK AND THE CONSOLE are armed before the navigation (`_netwatch.arm`, `arm_console`), or what built the page is already gone.
    let armed = b.call(Some(&page.session), "Network.enable", codec::dict(vec![]), Deadline::after(ATTACH_BUDGET)).map(|_| ()).and_then(|()| console::arm(b, page));
    if armed.is_ok() {
        b.note_network_on();
    }
    let mark = match armed {
        Ok(m) => m,
        Err(e) => return not_looked(url, format!("browser failed during capture: {}", failed_text(&e, ATTACH_BUDGET))),
    };
    match b.navigate(page, url, Deadline::after(NAVIGATE_BUDGET)) {
        Ok(_) => {}
        Err(CdpError::NoDocument { kind, detail }) => {
            let (kind, error_text) = match kind {
                "cancelled" => ("cancelled", detail.strip_suffix(" with no loader id").unwrap_or(&detail).to_string()),
                "download" => ("download", detail.clone()),
                _ => ("no-content", detail.clone()),
            };
            return with_arm(verdict("unverified", no_document_reason(url, kind, Some(&error_text))), "unverified:no-document");
        }
        Err(e) => return not_looked(url, format!("browser failed during capture: {}", failed_text(&e, NAVIGATE_BUDGET))),
    }
    let clock = RealClock::new();
    let mut reads = PageReads::new(b, page);
    let watched: Watched = settle::wait_for_capture(&mut reads, &clock, opts.settle);
    let final_url = closed::probe_top(b, page, "location.href", 15.0).ok().and_then(|v| v.as_str().map(str::to_string));
    if let Some(fu) = &final_url {
        if netwatch::origin_of(fu) != netwatch::origin_of(url) {
            return not_looked(url, format!("the document ended on {}, not {}: nothing was judged", text::printable(&iris_verdict::userinfo::mask_address(fu), Some(text::URL_LIMIT)).as_str(), text::printable(&iris_verdict::userinfo::mask_url(url), Some(text::URL_LIMIT)).as_str()));
        }
    }
    let mut run = match collect_run(b, page, url, opts, mark, watched, None, None) {
        Ok(r) => r,
        Err(e) => return not_looked(url, format!("browser failed during capture: {}", failed_text(&e, NAVIGATE_BUDGET))),
    };
    // the probe's status as the verdict reads it (withdrawn or unwitnessed against Chrome's record, else standing): `ritual._verify`'s own rule
    run.ev.status = match crate::status::withdraw(url, pf.status, run.ev.network.as_ref()).0 {
        crate::status::Standing::Stands => pf.status.map(i64::from),
        _ => None,
    };
    let mut out = judge(ctx, &run.ev);
    let put = |out: &mut Value, k: &str, v: Option<Value>| out.insert(k, v.unwrap_or(Value::Null));
    out.insert("url", Value::Str(url.to_string()));
    out.insert("final_url", run.final_url.clone().map_or(Value::Null, Value::Str));
    out.insert("settled", run.watched.settled.map_or(Value::Null, Value::Bool));
    out.insert("watched", Value::Float(run.watched_total));
    out.insert("console_errors", Value::List(run.ev.console_errors.iter().cloned().map(Value::Str).collect()));
    out.insert("network", run.ev.network.as_ref().map_or(Value::Null, Network::value));
    put(&mut out, "ink", run.ev.ink.clone());
    put(&mut out, "overflow", run.ev.overflow.clone());
    put(&mut out, "images", run.ev.images.clone());
    put(&mut out, "occlusion", run.ev.occlusion.clone());
    put(&mut out, "contrast", run.ev.contrast.clone());
    put(&mut out, "a11y", run.ev.a11y.clone());
    put(&mut out, "frames", run.ev.frames.clone());
    put(&mut out, "offscreen", run.offscreen.clone());
    out.insert("clipping", run.clipping.clone());
    out
}

// ---------------------------------------------------------------------------------------------------------------- the whole result of a shoot

/// What the one-shot driver knows about the run that the result reports.
pub struct Info<'a> {
    pub preflight: &'a preflight::Preflight,
    /// The viewport asked for (`None`: the documented default).
    pub window: Option<(i64, i64)>,
    pub blackhole: bool,
    /// The hosts the call (and a local profile file) widened the resolver rule with: the list the result reports and the reason says.
    pub widened: &'a [String],
    pub call_hosts: &'a [String],
    pub local_hosts: &'a [String],
    pub rule: Option<&'a str>,
    /// `on_capture`: told the judged PNG (see `oneshot::Hooks::capture`).
    pub on_capture: Option<&'a dyn Fn(&[u8])>,
    /// P8-31: what the frame-recurrence check found, when `--recurrence` asked for one (`out["recurrence"]`); `None` leaves the key `null`. It has
    /// already acted, if at all, on the `watched` this run was handed: a `recurred` lowered `settled` there, and this only REPORTS it.
    pub recurrence: Option<Value>,
    /// The sign-in's outcome (`out["login"]`), `None` when the run asked for none.
    pub login: Option<Value>,
    /// The `--after` flow's outcome (`out["after"]`), `None` when none was asked for.
    pub after: Option<Value>,
    /// See [`Evidence::landed_url`].
    pub landed_url: Option<String>,
}

fn events_value(events: &[Event]) -> Value {
    Value::List(
        events
            .iter()
            .map(|e| {
                Value::Dict(vec![
                    ("kind".into(), Value::Str(e.kind.to_string())),
                    ("text".into(), Value::Str(console::bound(&e.text))),
                    ("url".into(), e.url.as_ref().map_or(Value::Null, |u| Value::Str(text::cut_text(&iris_verdict::userinfo::mask_address(u), consts::URL_LIMIT as usize)))),
                    ("third_party".into(), e.third_party.map_or(Value::Null, Value::Bool)),
                ])
            })
            .collect(),
    )
}

/// The whole result of a `shoot`: the verdict the judge gives and every key `ritual.verify` stamps, read from this run. `Err` is a browser that
/// could not be asked, never a verdict.
///
/// # Errors
/// The page carries a frame, a canvas, a hover-gated rule, a stylesheet iris could not read or a dialog; its address moved or it ended
/// elsewhere; the content predicate found nothing of its own.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn shoot_result(ctx: &Ctx<'_>, gate_dir: &std::path::Path, b: &Browser, page: &Page, url: &str, opts: &Options, mark: iris_cdp::Cursor, watched: Watched, ready: Option<Value>, pre: Option<Pre>, info: &Info<'_>) -> Result<Value, CdpError> {
    let mut run = collect_run(b, page, url, opts, mark, watched, ready, pre)?;
    // THE PROBE'S STATUS AGAINST CHROME'S OWN RECORD (`_verify`, after the capture): withdrawn when Chrome was served the document, unwitnessed
    // when its record is blind, else it stands and `judge` reads it first.
    let (standing, rewritten) = crate::status::withdraw(url, info.preflight.status, run.ev.network.as_ref());
    let mut pf = info.preflight.clone();
    if let Some(why) = rewritten {
        pf.status = None;
        pf.reason = Some(why);
    }
    run.ev.status = pf.status.map(i64::from);
    run.ev.login = info.login.clone();
    run.ev.after = info.after.clone();
    run.ev.landed_url = info.landed_url.clone();
    // The bytes iris judged leave by a door of their own, once, when there are any (`ritual_verify.py:1312`).
    if let (Some(on_capture), Some(png)) = (info.on_capture, run.ev.png.as_deref().filter(|p| !p.is_empty())) {
        on_capture(png);
    }
    let judged = judge(ctx, &run.ev);
    let mut out = crate::result::unverified(&crate::result::Unverified {
        window: info.window,
        preflight: Some(&pf),
        resolver_rule: info.rule,
        call_allow_hosts: info.widened,
        ..crate::result::Unverified::new(url, "", info.blackhole)
    });
    let set = |out: &mut Value, k: &str, v: Value| crate::result::set(out, k, v);
    for k in ["verdict", "arm", "reason", "advisories"] {
        if let Some(v) = judged.get(k) {
            set(&mut out, k, v.clone());
        }
    }
    let verdict_word = judged.get("verdict").and_then(Value::as_str).unwrap_or("unverified").to_string();
    let mut reason = judged.get("reason").map_or_else(String::new, pyrepr::str_of);
    // Did the `unverified:moved` arm's own sentence become the reason? Asked BEFORE the withdrawal clause below appends to it, so the skip is the arm's own
    // sentence and not a string compare on a reason later code rewrites (the note was once appended twice and contradicted the arm).
    // `moved_between(url, (landed_url or "") if after is not None else final_url)`: a flow that navigates does so on purpose, and that end is `final_url`
    let moved = (if info.after.is_some() { Some(info.landed_url.as_deref().unwrap_or("")) } else { run.final_url.as_deref() }).and_then(|fu| crate::moved::moved_between(url, fu));
    let moved_said = moved.as_ref().is_some_and(|m| opts.stay && reason == crate::moved::moved_arm_reason(m));
    // THE WITHDRAWAL REACHES THE SENTENCE A CALLER QUOTES, on every verdict: `pass / rendered, console clean` over a withdrawn 403 is textually
    // identical to a pass on a page whose status iris actually checked, and it is not.
    if let crate::status::Standing::Withdrawn(st) = standing {
        reason = crate::status::withdrawn_clause(&reason, st);
    }
    // A SAME-ORIGIN PATH MOVE, SAID ON THE SENTENCE, on EVERY verdict (the fact is true of the run, not of the arm): no caller reads `final_url`,
    // and a `pass` over a document that ended on /login.html is otherwise textually identical to a `pass` over the route asked for.
    if let Some(m) = moved.as_ref().filter(|_| !moved_said) {
        reason = format!("{reason} ({})", crate::moved::moved_note(m));
    }
    let note = readings::a11y_unread_note(run.ev.a11y.as_ref());
    if !note.is_empty() && verdict_word != "fail:unlabeled" {
        reason = format!("{reason} ({note})");
    }
    let note = readings::images_third_party_note(run.ev.images.as_ref(), info.blackhole);
    if !note.is_empty() && verdict_word != "fail:images" {
        reason = format!("{reason} ({note})");
    }
    let bh_note = netwatch::blackholed_note(&run.blackholed.0, run.blackholed.1);
    if !bh_note.is_empty() {
        reason = format!("{reason} ({bh_note})");
    }
    let reason = crate::result::say_blackhole(&crate::result::say_widened(&reason, info.call_hosts, info.blackhole, info.local_hosts), info.blackhole);
    set(&mut out, "reason", Value::Str(reason));
    set(&mut out, "png_bytes", Value::Int(run.ev.png.as_ref().map_or(0, Vec::len) as i64));
    set(&mut out, "console_errors", Value::List(run.ev.console_errors.iter().map(|e| Value::Str(console::bound(e))).collect()));
    set(&mut out, "console_events", events_value(&run.console_events));
    set(&mut out, "hover", run.hover.clone());
    set(&mut out, "network", run.ev.network.as_ref().map_or(Value::Null, Network::value));
    set(&mut out, "settled", run.watched.settled.map_or(Value::Null, Value::Bool));
    set(&mut out, "watched", Value::Float((run.watched_total * 100.0).round() / 100.0));
    // `allow_hosts=tuple(allow_hosts or ())` of `_verify`, which `_run_browser` hands the plan's EFFECTIVE list (the profile serving the origin first, shipped or a file, then the
    // call's): NOT `call_allow_hosts` (the call's plus a file's, the list a reason says), which leaves out a shipped profile's list and puts the call first
    set(&mut out, "allow_hosts", Value::List(opts.hosts.iter().map(|h| Value::Str(h.clone())).collect()));
    set(&mut out, "bounce_tested", Value::Bool(run.ev.bounced));
    set(&mut out, "canvases", run.ev.canvases.as_ref().and_then(|c| c.get("total")).cloned().unwrap_or(Value::Null));
    set(&mut out, "canvas_unread_scopes", crate::canvas::unread_scopes(run.ev.canvases.as_ref()).map_or(Value::Null, Value::Int));
    // `round(ink_reading.get("ink", 0.0), 6)`: an integer the page sent (0) stays an integer, a float is rounded to six places
    set(&mut out, "ink", match run.ev.ink.as_ref().and_then(|i| i.get("ink")) {
        Some(Value::Int(n)) => Value::Int(*n),
        Some(Value::Float(f)) => Value::Float((f * 1e6).round_ties_even() / 1e6),
        _ => Value::Null,
    });
    set(&mut out, "login", info.login.clone().unwrap_or(Value::Null));
    set(&mut out, "after", info.after.clone().unwrap_or(Value::Null));
    set(&mut out, "final_url", run.final_url.clone().map_or(Value::Null, Value::Str));
    set(&mut out, "moved", moved.map_or(Value::Null, |m| Value::Dict(vec![("asked".into(), Value::Str(m.asked)), ("ended".into(), Value::Str(m.ended))])));
    set(&mut out, "overflow", run.ev.overflow.clone().unwrap_or(Value::Null));
    set(&mut out, "clipping", run.clipping.clone());
    set(&mut out, "frames", run.ev.frames.clone().unwrap_or(Value::Null));
    set(&mut out, "images", run.ev.images.clone().unwrap_or(Value::Null));
    set(&mut out, "occlusion", run.ev.occlusion.clone().unwrap_or(Value::Null));
    set(&mut out, "offscreen", run.offscreen.clone().unwrap_or(Value::Null));
    set(&mut out, "contrast", run.ev.contrast.clone().unwrap_or(Value::Null));
    set(&mut out, "a11y", run.ev.a11y.clone().unwrap_or(Value::Null));
    set(&mut out, "dialogs", crate::dialogs::value(run.ev.dialogs.as_deref().unwrap_or_default()));
    set(&mut out, "ready", run.ev.ready.clone().unwrap_or(Value::Null));
    if let Some(recurrence) = &info.recurrence {
        set(&mut out, "recurrence", recurrence.clone());
    }
    match standing {
        crate::status::Standing::Withdrawn(st) => set(&mut out, "status_withdrawn", Value::Int(st)),
        // not claimed and not withdrawn: it rides on the preflight, where the blindness arm's reason names it
        crate::status::Standing::Unwitnessed(st) => {
            if let Some(Value::Dict(items)) = out.get("preflight").cloned() {
                let mut items = items;
                items.push(("status_unwitnessed".to_string(), Value::Int(st)));
                set(&mut out, "preflight", Value::Dict(items));
            }
        }
        crate::status::Standing::Stands => {}
    }
    set(
        &mut out,
        "blackholed",
        Value::List(
            run.blackholed
                .0
                .iter()
                .map(|r| {
                    Value::Dict(vec![
                        ("host".into(), Value::Str(r.host.clone())),
                        ("types".into(), Value::Dict(r.types.iter().map(|(k, n)| ((*k).to_string(), Value::Int(*n))).collect())),
                        ("count".into(), Value::Int(r.count)),
                    ])
                })
                .collect(),
        ),
    );
    // `_arms.stamp(out)` of `_verify` stamps the top dict only, BEFORE the readings are attached (the print boundary stamps the tree again for the JSON form)
    iris_verdict::arms::stamp_top(&mut out);
    checks::gate(&mut out, gate_dir);
    Ok(in_the_frozen_order(out, &judged))
}

/// The key order `ritual_verify._verify` builds a judged result in, which only the human form prints (`cli._emit` writes `obj.items()` line by line; the JSON form is read as a mapping):
/// `judge`'s own keys in its order (`verdict`, then `arm` for an `unverified` arm, `reason`, `advisories`), then `url`, `preflight` and `allow_hosts` (the call's keywords), then `arm` when
/// `judge` gave none (`_arms.stamp` appends it), then the readings in the order the frozen function sets them. Anything else keeps its place after them.
fn in_the_frozen_order(out: Value, judged: &Value) -> Value {
    const AFTER_STAMP: [&str; 38] = [
        "network", "png_bytes", "console_errors", "console_events", "hover", "settled", "watched", "canvases", "bounce_tested", "canvas_unread_scopes", "ink", "login", "after", "final_url", "stability", "film",
        "recurrence", "overflow", "clipping", "frames", "widths", "images", "occlusion", "offscreen", "contrast", "a11y", "viewport", "blackhole", "navigation", "moved", "status_withdrawn", "busy",
        "slots_unavailable", "dialogs", "ready", "blackholed", "resolver_rule", "isolation",
    ];
    let Value::Dict(items) = out else { return out };
    let mut order: Vec<&str> = Vec::new();
    if let Value::Dict(base) = judged {
        order.extend(base.iter().map(|(k, _)| k.as_str()).filter(|k| ["verdict", "arm", "reason", "advisories"].contains(k)));
    }
    for k in ["url", "preflight", "allow_hosts", "arm"].into_iter().chain(AFTER_STAMP) {
        if !order.contains(&k) {
            order.push(k);
        }
    }
    let mut placed: Vec<(String, Value)> = order.iter().filter_map(|k| items.iter().find(|(n, _)| n == k).cloned()).collect();
    placed.extend(items.iter().filter(|(n, _)| !order.contains(&n.as_str())).cloned());
    Value::Dict(placed)
}

#[cfg(test)]
mod frozen_order_tests {
    use super::*;

    fn keys(v: &Value) -> Vec<String> {
        let Value::Dict(items) = v else { panic!() };
        items.iter().map(|(k, _)| k.clone()).collect()
    }

    #[test]
    fn a_judged_result_is_in_the_order_the_frozen_assembly_builds_it() {
        let scrambled = Value::Dict(
            ["isolation", "network", "device", "arm", "preflight", "reason", "film", "url", "verdict", "allow_hosts", "png_bytes"].iter().map(|k| ((*k).to_string(), Value::Null)).collect(),
        );
        let pass = Value::Dict(vec![("verdict".to_string(), Value::Null), ("reason".to_string(), Value::Null)]);
        assert_eq!(keys(&in_the_frozen_order(scrambled.clone(), &pass)), ["verdict", "reason", "url", "preflight", "allow_hosts", "arm", "network", "png_bytes", "film", "isolation", "device"]);
        // an `unverified` arm's judge result already carries its arm in second place, and it stays there
        let arm = Value::Dict(vec![("verdict".to_string(), Value::Null), ("arm".to_string(), Value::Null), ("reason".to_string(), Value::Null)]);
        assert_eq!(&keys(&in_the_frozen_order(scrambled, &arm))[..6], ["verdict", "arm", "reason", "url", "preflight", "allow_hosts"]);
    }
}
