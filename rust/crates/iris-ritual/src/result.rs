//! The full-shaped results of the one-shot's early answers: `ritual.unverified`, the preflight verdict of `ritual._verify` and its
//! `no_document`. Every path out of the ritual carries the same key set, so a caller keying `res["console_errors"]` never gets a `KeyError`
//! just because the target was unreachable; building them all here is what makes that structural.
//!
//! The keys are in the frozen Python's insertion order (the JSON it prints is in that order; a comparison is by key, but a human reads the
//! order). A value iris never measured is `null`, never a zero: "no canvases found" is a measurement it did not take.

use iris_session::hostlist;
use iris_verdict::arms::Arm;
use iris_verdict::Value;

use crate::preflight::Preflight;

/// `ritual.BLACKHOLE_OFF_NOTE`.
pub const BLACKHOLE_OFF_NOTE: &str = "iris did NOT blackhole third-party hosts for this run (--allow-all-hosts), so the page loaded whatever it asked for and this capture is NOT isolated from anybody else's CDN, fonts, trackers or flakes";

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// The request's url (caller text) as a printed document holds it: a real U+10FFFF doubled, so the writer never reads the caller's two real characters as a lone
/// surrogate. The url that is dialled and navigated to stays as the caller typed it; only this echo is encoded.
fn typed(x: &str) -> String {
    iris_session::pyprint::encode_real(x)
}

fn pair(k: &str, v: Value) -> (String, Value) {
    (k.to_string(), v)
}

fn null(k: &str) -> (String, Value) {
    pair(k, Value::Null)
}

fn strings(items: &[String]) -> Value {
    Value::List(items.iter().map(|x| Value::Str(x.clone())).collect())
}

/// `clipping.unread(reason)`.
fn clipping_unread(reason: &str) -> Value {
    Value::Dict(vec![
        pair("measured", Value::Bool(false)),
        pair("reason", s(reason)),
        null("controls_total"),
        null("fully_clipped"),
        null("partly_clipped"),
        null("by_kind"),
        null("unknown_clip"),
        null("tiny_skipped"),
        null("not_rendered"),
        null("scanned"),
        null("unscanned"),
        null("unscanned_at_least"),
        null("truncated"),
        null("unread_frames"),
        pair("examples", Value::List(vec![])),
        null("document"),
    ])
}

/// `frames.unmeasured(reason)`.
fn frames_unmeasured(reason: &str) -> Value {
    Value::Dict(vec![
        pair("measured", Value::Bool(false)),
        pair("reason", s(reason)),
        null("viewport"),
        null("count"),
        null("shown"),
        null("read"),
        null("unread"),
        null("not_shown"),
        null("unplaced"),
        null("inside_unread"),
        null("unexamined"),
        null("capped"),
        null("union"),
        null("threshold"),
        null("dominates"),
        pair("frames", Value::List(vec![])),
        pair("checks_asked", Value::List(vec![])),
    ])
}

/// `ritual._say_blackhole`.
#[must_use]
pub fn say_blackhole(reason: &str, blackhole: bool) -> String {
    if blackhole { reason.to_string() } else { format!("{reason} ({BLACKHOLE_OFF_NOTE})") }
}

/// `ritual._say_call_widened`: the P7-23 widening clause, when this CALL named hosts to allow.
#[must_use]
pub fn say_call_widened(reason: &str, call_hosts: &[String], blackhole: bool) -> String {
    if call_hosts.is_empty() {
        return reason.to_string();
    }
    let hosts = hostlist::say(call_hosts);
    if !blackhole {
        return format!("{reason} (--allow-host {hosts} was moot: --allow-all-hosts already lets every host resolve)");
    }
    let internal: Vec<String> = call_hosts.iter().filter(|h| hostlist::is_internal(h)).cloned().collect();
    if !internal.is_empty() {
        return format!(
            "{reason} (the blackhole was WIDENED TO INTERNAL HOSTS for this run (isolation: widened-to-internal): internal host(s) {} allowed: the page can reach services on this machine or network under that name; all hosts allowed by --allow-host: {hosts})",
            hostlist::say(&internal)
        );
    }
    format!("{reason} (the blackhole was WIDENED for this run: hosts allowed by --allow-host: {hosts})")
}

/// `ritual._say_widened`: the call's clause, then a local profile file's clause of its own.
#[must_use]
pub fn say_widened(reason: &str, call_hosts: &[String], blackhole: bool, profile_hosts: &[String]) -> String {
    let said = say_call_widened(reason, call_hosts, blackhole);
    if profile_hosts.is_empty() {
        return said;
    }
    if !blackhole {
        return format!("{said} (the local profile file's hosts {} were moot: --allow-all-hosts already lets every host resolve)", hostlist::say(profile_hosts));
    }
    format!("{said} (the blackhole was WIDENED for this run by a local profile file, which iris has not reviewed: hosts it allows: {})", hostlist::say(profile_hosts))
}

/// `ritual._refusal_arm`: the arm of a verdict that never reached `judge`.
fn refusal_arm(reason: &str, busy: bool, slots_unavailable: bool, arm: Option<&str>) -> String {
    if let Some(a) = arm {
        return a.to_string();
    }
    if busy {
        return "refused:busy".to_string();
    }
    if slots_unavailable {
        return "refused:slots-unavailable".to_string();
    }
    // `^(refused|unverified):[a-z][a-z0-9-]*`
    let token_len = ["refused:", "unverified:"].iter().find_map(|p| {
        let rest = reason.strip_prefix(p)?;
        let mut chars = rest.chars();
        if !chars.next().is_some_and(|c| c.is_ascii_lowercase()) {
            return None;
        }
        Some(p.len() + 1 + chars.take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-').count())
    });
    if let Some(n) = token_len {
        let token = &reason[..n];
        if matches!(Arm::of_word(token), Arm::Named(_)) {
            return token.to_string();
        }
    }
    if reason.starts_with("chrome-headless-shell not installed") {
        return "refused:no-browser".to_string();
    }
    "unverified:not-looked".to_string()
}

/// What `ritual.unverified(url, reason, ...)` is given.
#[derive(Clone, Debug)]
pub struct Unverified<'a> {
    pub url: &'a str,
    pub reason: &'a str,
    pub preflight: Option<&'a Preflight>,
    /// The viewport asked for (`None`: the documented default, 1280 by 800).
    pub window: Option<(i64, i64)>,
    pub blackhole: bool,
    pub busy: Option<Value>,
    pub slots_unavailable: Option<Value>,
    pub resolver_rule: Option<&'a str>,
    pub call_allow_hosts: &'a [String],
    pub arm: Option<&'a str>,
}

impl<'a> Unverified<'a> {
    #[must_use]
    pub fn new(url: &'a str, reason: &'a str, blackhole: bool) -> Unverified<'a> {
        Unverified { url, reason, preflight: None, window: None, blackhole, busy: None, slots_unavailable: None, resolver_rule: None, call_allow_hosts: &[], arm: None }
    }
}

/// `ritual.unverified`: a full-shaped "I could not look" verdict.
#[must_use]
pub fn unverified(a: &Unverified<'_>) -> Value {
    let arm = refusal_arm(a.reason, a.busy.is_some(), a.slots_unavailable.is_some(), a.arm);
    let preflight = match a.preflight {
        Some(p) => p.to_value(),
        None => Value::Dict(vec![
            pair("ok", Value::Bool(false)),
            null("status"),
            pair("reason", s(a.reason)),
            null("host"),
            null("port"),
        ]),
    };
    let none_read = "iris read no document for this verdict (it was refused, or the navigation produced none)";
    let (w, h) = a.window.unwrap_or((1280, 800));
    Value::Dict(vec![
        pair("verdict", s("unverified")),
        pair("arm", Value::Str(arm)),
        pair("reason", Value::Str(say_blackhole(a.reason, a.blackhole))),
        pair("url", s(&typed(a.url))),
        pair("preflight", preflight),
        pair("png_bytes", Value::Int(0)),
        pair("console_errors", Value::List(vec![])),
        pair("console_events", Value::List(vec![])),
        null("hover"),
        null("network"),
        null("settled"),
        null("watched"),
        pair("allow_hosts", Value::List(vec![])),
        null("canvases"),
        pair("bounce_tested", Value::Bool(false)),
        null("canvas_unread_scopes"),
        null("ink"),
        null("login"),
        null("stability"),
        null("film"),
        null("recurrence"),
        null("overflow"),
        pair("clipping", clipping_unread(none_read)),
        pair("frames", frames_unmeasured(none_read)),
        null("widths"),
        null("images"),
        null("occlusion"),
        null("offscreen"),
        null("contrast"),
        null("a11y"),
        null("after"),
        null("final_url"),
        null("navigation"),
        null("moved"),
        null("status_withdrawn"),
        pair("busy", a.busy.clone().unwrap_or(Value::Null)),
        pair("slots_unavailable", a.slots_unavailable.clone().unwrap_or(Value::Null)),
        null("dialogs"),
        null("ready"),
        null("blackholed"),
        pair("resolver_rule", a.resolver_rule.map_or(Value::Null, s)),
        pair("isolation", s(hostlist::isolation(a.call_allow_hosts, a.blackhole))),
        pair("viewport", Value::List(vec![Value::Int(w), Value::Int(h)])),
        pair("blackhole", Value::Bool(a.blackhole)),
    ])
}

/// Replace the value of `key` in a dict result (it must be there).
pub fn set(result: &mut Value, key: &str, value: Value) {
    if let Value::Dict(items) = result {
        match items.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = value,
            None => items.push((key.to_string(), value)),
        }
    }
}

/// `ritual_judge._judge`'s first two arms, the only ones the answers before a page is read can reach: the preflight said no (`unreachable`, or
/// `fail:status` for a server that answered 4xx or 5xx), or the navigation produced no document (`unverified:no-document`). `None` is "the
/// page was reached, and judging it is a later row's".
#[must_use]
pub fn judge_early(pf: &Preflight, url: &str, navigation: Option<&Navigation>) -> Option<(&'static str, Option<&'static str>, String)> {
    let status = pf.status;
    if !pf.ok && status.is_none_or(|st| st < 400) {
        return Some(("unreachable", None, pf.reason.clone().filter(|r| !r.is_empty()).unwrap_or_else(|| "target not answering".to_string())));
    }
    if let Some(st) = status.filter(|st| *st >= 400) {
        let at = if url.is_empty() { String::new() } else { format!(" ({})", typed(&iris_verdict::userinfo::mask_url(url))) };
        return Some(("fail:status", None, format!("server answered {st}{at}; iris did not observe the intended page")));
    }
    navigation.map(|n| ("unverified", Some("unverified:no-document"), n.reason.clone()))
}

/// A navigation that produced no document (`browser.NoDocument.navigation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Navigation {
    pub url: String,
    /// `download`, `no-content` or `cancelled`.
    pub kind: &'static str,
    pub error_text: Option<String>,
    pub is_download: bool,
    pub reason: String,
}

impl Navigation {
    #[must_use]
    pub fn to_value(&self) -> Value {
        Value::Dict(vec![
            pair("url", s(&self.url)),
            pair("kind", s(self.kind)),
            pair("error_text", self.error_text.as_deref().map_or(Value::Null, s)),
            pair("is_download", Value::Bool(self.is_download)),
            pair("reason", s(&self.reason)),
        ])
    }
}

/// The result of a run whose preflight said no (`ritual._verify` with no browser): the judge's verdict word and reason, then every key the
/// ritual carries, each unmeasured one `null`.
#[must_use]
pub fn preflight_failed(
    url: &str,
    pf: &Preflight,
    window: Option<(i64, i64)>,
    blackhole: bool,
    resolver_rule: Option<&str>,
    call_hosts: &[String],
    profile_hosts: &[String],
) -> Option<Value> {
    let (verdict, _, reason) = judge_early(pf, url, None)?;
    let widened = hostlist::merge(&[call_hosts, profile_hosts]);
    let nothing = "iris did not load the page (the preflight did not pass), so there was nothing to read";
    let (w, h) = window.unwrap_or((1280, 800));
    let arm = Arm::of_word(verdict).to_value();
    Some(Value::Dict(vec![
        pair("verdict", s(verdict)),
        pair("reason", Value::Str(say_blackhole(&say_widened(&reason, call_hosts, blackhole, profile_hosts), blackhole))),
        pair("url", s(&typed(url))),
        pair("preflight", pf.to_value()),
        pair("arm", arm),
        pair("png_bytes", Value::Int(0)),
        pair("console_errors", Value::List(vec![])),
        pair("console_events", Value::List(vec![])),
        null("hover"),
        null("network"),
        null("settled"),
        null("watched"),
        pair("allow_hosts", Value::List(vec![])),
        null("canvases"),
        pair("bounce_tested", Value::Bool(false)),
        null("canvas_unread_scopes"),
        null("ink"),
        null("login"),
        null("stability"),
        null("film"),
        null("recurrence"),
        null("overflow"),
        pair("clipping", clipping_unread(nothing)),
        pair("frames", frames_unmeasured(nothing)),
        null("widths"),
        null("images"),
        null("occlusion"),
        null("offscreen"),
        null("contrast"),
        null("a11y"),
        null("after"),
        null("final_url"),
        null("navigation"),
        null("moved"),
        null("status_withdrawn"),
        null("busy"),
        null("slots_unavailable"),
        null("dialogs"),
        null("ready"),
        null("blackholed"),
        pair("resolver_rule", resolver_rule.map_or(Value::Null, s)),
        pair("isolation", s(hostlist::isolation(&widened, blackhole))),
        pair("viewport", Value::List(vec![Value::Int(w), Value::Int(h)])),
        pair("blackhole", Value::Bool(blackhole)),
    ]))
}

/// `_verify.no_document`: the verdict of a TARGET navigation that produced no document. Built from [`unverified`] so the key set cannot
/// drift, then decided by the judge, which is `unverified:no-document` unless an arm that outranks it (a 404 the server really sent)
/// says otherwise. No capture is taken: the tab is still on a document that is not the page.
#[must_use]
pub fn no_document(
    url: &str,
    pf: &Preflight,
    nav: &Navigation,
    window: Option<(i64, i64)>,
    blackhole: bool,
    resolver_rule: Option<&str>,
    call_hosts: &[String],
    profile_hosts: &[String],
) -> Value {
    let (verdict, arm, reason) = judge_early(pf, url, Some(nav)).unwrap_or(("unverified", Some("unverified:no-document"), nav.reason.clone()));
    let widened = hostlist::merge(&[call_hosts, profile_hosts]);
    let said = say_widened(&reason, call_hosts, blackhole, profile_hosts);
    let mut out = unverified(&Unverified { url, reason: &said, preflight: Some(pf), window, blackhole, busy: None, slots_unavailable: None, resolver_rule, call_allow_hosts: &widened, arm: None });
    set(&mut out, "verdict", s(verdict));
    set(&mut out, "arm", arm.map_or_else(|| Arm::of_word(verdict).to_value(), s));
    set(&mut out, "navigation", nav.to_value());
    set(&mut out, "login", Value::Null);
    out
}

/// Strings of a host list as a value (`allow_hosts`).
#[must_use]
pub fn hosts_value(hosts: &[String]) -> Value {
    strings(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_arm_is_read_from_the_state_token_and_the_install_words() {
        assert_eq!(refusal_arm("refused:scheme: x", false, false, None), "refused:scheme");
        assert_eq!(refusal_arm("refused:allow-host: x", false, false, None), "refused:allow-host");
        assert_eq!(refusal_arm("chrome-headless-shell not installed", false, false, None), "refused:no-browser");
        assert_eq!(refusal_arm("browser failed during capture: x", false, false, None), "unverified:not-looked");
        assert_eq!(refusal_arm("refused:nonsense: x", false, false, None), "unverified:not-looked");
        assert_eq!(refusal_arm("anything", true, false, None), "refused:busy");
    }

    /// `ritual.unverified(...).keys()` of the frozen Python, in order (44 of them).
    const PYTHON_KEYS: &[&str] = &["verdict", "arm", "reason", "url", "preflight", "png_bytes", "console_errors", "console_events", "hover", "network", "settled", "watched", "allow_hosts", "canvases", "bounce_tested", "canvas_unread_scopes", "ink", "login", "stability", "film", "recurrence", "overflow", "clipping", "frames", "widths", "images", "occlusion", "offscreen", "contrast", "a11y", "after", "final_url", "navigation", "moved", "status_withdrawn", "busy", "slots_unavailable", "dialogs", "ready", "blackholed", "resolver_rule", "isolation", "viewport", "blackhole"];

    #[test]
    fn an_unverified_carries_the_whole_key_set_in_order() {
        let v = unverified(&Unverified::new("http://x/", "r", true));
        let Value::Dict(items) = &v else { panic!() };
        let got: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(got, PYTHON_KEYS);
    }

    #[test]
    fn the_judge_reads_a_preflight_that_said_no() {
        let mut pf = Preflight { ok: false, status: None, reason: Some("nothing listening".into()), host: None, port: None, via: None, skipped_for_scheme: None };
        assert_eq!(judge_early(&pf, "http://x/", None), Some(("unreachable", None, "nothing listening".to_string())));
        pf.status = Some(503);
        assert_eq!(judge_early(&pf, "http://x/", None).unwrap().0, "fail:status");
        pf.ok = true;
        pf.status = Some(200);
        assert_eq!(judge_early(&pf, "http://x/", None), None);
    }
}
