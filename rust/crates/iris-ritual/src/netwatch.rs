//! The network arm (`iris/netwatch.py`), P8-28: a page that renders perfectly while its API returns 500.
//!
//! COLLECTION IS AT THE CDP EVENT LEVEL, keyed by `requestId` (one request produces several events, and counting events would report a single
//! 500 as two or three failures). THE SCOPING IS WHAT MAKES THE ARM USABLE: iris's resolver rule kills every external request on purpose, so
//! the default policy `target` counts a failure on the target's host and never one the sandbox caused. A request iris cannot classify (a `data:`
//! or `blob:` url, a malformed one) is OUT of scope under every policy but `open`.
//!
//! `unverified:network` is this reading when events were dropped and nothing seen failed (a run that lost events cannot say its network was clean),
//! or when the policy is unknown. A request iris itself blocked (`Network.setBlockedURLs`, Chrome's `blockedReason: inspector`) is neither a failure
//! nor a counted request: it is LISTED under `blocked`, never silent.
//!
//! NOT NATIVE YET, said once: the `navigated_away` list (a request iris's own navigation cancelled while it left the old document) needs the reader
//! to mark a `loadingFailed` that arrives during `Browser::navigate`; the one-shot navigates once from `about:blank`, so nothing is in flight to
//! cancel, and the row that bounces or signs in (P8-30, P8-39) adds the mark.

use std::collections::{BTreeMap, HashMap};

use iris_cdp::log::EventData;
use iris_verdict::withhold;
use iris_verdict::{pystr, text, Value};

use crate::consts;

/// `netwatch._SCHEME`: a bare scheme name.
fn is_scheme(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}

/// `_split_scheme`: `(scheme, text after "://")` for a url that opens with `scheme://`, else `None`. `://` is an authority marker ONLY when
/// everything before it is a bare scheme name at the START of the string (a `data:` URI whose payload quotes a url is never that url's host).
fn split_scheme(url: &str) -> Option<(&str, &str)> {
    let at = url.find("://").filter(|a| *a > 0)?;
    is_scheme(&url[..at]).then(|| (&url[..at], &url[at + 3..]))
}

/// `_origin`: `(scheme, host, port)`, the port normalised against the scheme's default.
#[must_use]
pub fn origin_of(url: &str) -> (Option<String>, Option<String>, Option<String>) {
    let Some((scheme, rest)) = split_scheme(url).filter(|(_, rest)| !rest.is_empty()) else { return (None, None, None) };
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    let (host, port): (String, Option<String>) = if authority.starts_with('[') {
        let (h, _, tail) = partition(authority, ']');
        (h[1..].to_string(), Some(tail.trim_start_matches(':').to_string()).filter(|p| !p.is_empty()))
    } else {
        let (h, _, p) = partition(authority, ':');
        (h.to_string(), Some(p.to_string()).filter(|p| !p.is_empty()))
    };
    let scheme = pystr::lower(scheme);
    let port = port.or_else(|| match scheme.as_str() {
        "http" | "ws" => Some("80".to_string()),
        "https" | "wss" => Some("443".to_string()),
        _ => None,
    });
    let host = pystr::lower(&host);
    (Some(scheme).filter(|s| !s.is_empty()), Some(host).filter(|h| !h.is_empty()), port)
}

/// `str.partition(sep)`.
fn partition(s: &str, sep: char) -> (&str, &str, &str) {
    match s.find(sep) {
        Some(i) => (&s[..i], &s[i..=i], &s[i + sep.len_utf8()..]),
        None => (s, "", ""),
    }
}

/// `_path`: the path of a url without its query or fragment; `None` if unparseable. Matching is on the PATH and never on the whole url.
#[must_use]
pub fn path_of(url: &str) -> Option<String> {
    let (_, rest) = split_scheme(url)?;
    let mut path = match rest.split_once('/') {
        Some((_, tail)) => format!("/{tail}"),
        None => "/".to_string(),
    };
    for cut in ['?', '#'] {
        path = path.split(cut).next().unwrap_or("").to_string();
    }
    Some(path)
}

/// `_host_declared`: exact host, or a single leading `*.` wildcard over its SUBDOMAINS (`*.x` covers `a.x` and `a.b.x`, never `x`).
#[must_use]
pub fn host_declared(host: &str, also_hosts: &[String]) -> bool {
    if host.is_empty() || also_hosts.is_empty() {
        return false;
    }
    let trim = |s: &str| pystr::lower(s.trim_matches(pystr::is_space)).trim_end_matches('.').to_string();
    let host = trim(host);
    also_hosts.iter().map(|p| trim(p)).filter(|p| !p.is_empty()).any(|pat| match pat.strip_prefix("*.") {
        Some(suffix) => host.ends_with(&format!(".{suffix}")),
        None => host == pat,
    })
}

/// `in_scope`: is a failure on this request the APP's fault, under this policy?
#[must_use]
pub fn in_scope(target_url: &str, request_url: Option<&str>, policy: &str, also_hosts: &[String]) -> bool {
    if policy == "open" {
        return true;
    }
    let (ts, th, tp) = origin_of(target_url);
    let (rs, rh, rp) = request_url.map_or((None, None, None), origin_of);
    let (Some(th), Some(rh)) = (th, rh) else { return false };
    if host_declared(&rh, also_hosts) {
        return true;
    }
    if policy == "local" {
        return (ts, &th, tp) == (rs, &rh, rp);
    }
    th == rh
}

/// One request, folded from its events.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Request {
    pub url: Option<String>,
    pub status: Option<i64>,
    pub failure: Option<String>,
    pub initial_url: Option<String>,
    pub blocked_by: Option<String>,
    pub own_navigation: bool,
    pub kind: Option<String>,
}

fn nonempty(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
}

/// `_fold`: `(requests, order)`: every Network event folded by `requestId`, in first-seen order.
#[must_use]
pub fn fold(events: &[&EventData]) -> (HashMap<String, Request>, Vec<String>) {
    let mut requests: HashMap<String, Request> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for e in events {
        if !e.method.starts_with("Network.") {
            continue;
        }
        let Some(rid) = nonempty(e.params.get("requestId")) else { continue };
        if !requests.contains_key(&rid) {
            requests.insert(rid.clone(), Request::default());
            order.push(rid.clone());
        }
        let entry = requests.get_mut(&rid).expect("inserted above");
        match e.method.as_str() {
            "Network.requestWillBeSent" => {
                // CDP re-fires requestWillBeSent with the SAME requestId on every redirect hop, so `url` ends up the LAST url in the chain; the first is
                // what the page asked for, and the optional-path waiver needs both
                let url = e.params.get("request").and_then(|r| r.get("url")).and_then(Value::as_str).map(str::to_string);
                if entry.initial_url.is_none() {
                    entry.initial_url = url.clone();
                }
                entry.url = url;
                entry.kind = nonempty(e.params.get("type")).or_else(|| entry.kind.take());
            }
            "Network.responseReceived" => {
                let response = e.params.get("response");
                if entry.url.as_deref().is_none_or(str::is_empty) {
                    entry.url = response.and_then(|r| r.get("url")).and_then(Value::as_str).map(str::to_string);
                }
                entry.status = match response.and_then(|r| r.get("status")) {
                    Some(Value::Int(n)) => Some(*n),
                    Some(Value::Float(f)) => Some(*f as i64),
                    _ => None,
                };
            }
            "Network.loadingFailed" => {
                entry.failure = Some(nonempty(e.params.get("errorText")).unwrap_or_else(|| "loading failed".to_string()));
                if entry.kind.is_none() {
                    entry.kind = nonempty(e.params.get("type"));
                }
                entry.blocked_by = e.params.get("blockedReason").and_then(Value::as_str).map(str::to_string);
            }
            _ => {}
        }
    }
    (requests, order)
}

fn whole(url: Option<&str>, secrets: &[&str]) -> Option<String> {
    let safe = text::printable(url?, None).into_string();
    if secrets.is_empty() {
        Some(safe)
    } else {
        Some(withhold::scrub(&safe, secrets, false, withhold::SHORT_PASSWORD))
    }
}

fn shown(url: Option<&str>) -> Option<String> {
    url.map(|u| text::printable(&iris_verdict::userinfo::mask_address(u), Some(consts::URL_LIMIT as usize)).into_string())
}

/// `judge`'s waiver note on a `pass`: ` (N declared-optional 404 waived: /a, /b)`, or empty when nothing was waived. A waived failure must reach the sentence a reader quotes
/// (`verdict` and `reason` are what an agent and an MCP client read first): without it a pass carrying a waived 404 is textually identical to a pass over a genuinely clean
/// network. The verdict stays `pass`, because a declared, reviewed, committed exception IS a pass; what changes is that the sentence stops overclaiming. The status named is the one
/// the SERVER sent, never a hardcoded 404, so a widening of the excusal guard past 404 is noticed in this sentence.
#[must_use]
pub fn excused_note(excused: &[Row]) -> String {
    if excused.is_empty() {
        return String::new();
    }
    let mut codes: Vec<i64> = excused.iter().filter_map(|r| r.status.flatten()).filter(|s| *s != 0).collect();
    codes.sort_unstable();
    codes.dedup();
    let code_note = if codes.is_empty() { "absent".to_string() } else { codes.iter().map(i64::to_string).collect::<Vec<_>>().join("/") };
    let paths = excused.iter().take(3).map(|r| shown(r.url.as_deref().and_then(path_of).as_deref()).unwrap_or_else(|| "?".to_string())).collect::<Vec<_>>().join(", ");
    format!(" ({} declared-optional {code_note}{} waived: {paths})", excused.len(), if excused.len() == 1 { "" } else { "s" })
}

/// `_excused`: may this failure be waived because the caller declared the path optional? EXACTLY a declared path, and a 404 and nothing else,
/// and a redirect never inherits the waiver.
fn excused(entry: &Request, optional: &[String]) -> bool {
    if optional.is_empty() || entry.status != Some(consts::NETWORK_ABSENT_STATUS) {
        return false;
    }
    let Some(p) = entry.url.as_deref().and_then(path_of).filter(|p| !p.is_empty() && optional.contains(p)) else { return false };
    entry.initial_url.as_deref().is_none_or(|first| path_of(first).as_deref() == Some(p.as_str()))
}

/// One listed request: `{url, status, reason}` (a `blocked` or `navigated_away` row has no status).
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub url: Option<String>,
    pub status: Option<Option<i64>>,
    pub reason: String,
}

impl Row {
    fn value(&self) -> Value {
        let mut pairs = vec![("url".to_string(), self.url.clone().map_or(Value::Null, Value::Str))];
        if let Some(s) = self.status {
            pairs.push(("status".to_string(), s.map_or(Value::Null, Value::Int)));
        }
        pairs.push(("reason".to_string(), Value::Str(self.reason.clone())));
        Value::Dict(pairs)
    }
}

/// The network reading (`netwatch.result`): every key on every path.
#[derive(Clone, Debug, PartialEq)]
pub struct Network {
    pub state: String,
    pub reason: String,
    pub policy: Option<String>,
    pub origin: Option<String>,
    pub failures: Vec<Row>,
    pub counted: i64,
    pub total: i64,
    pub dropped: i64,
    pub excused: Vec<Row>,
    pub blocked: Vec<Row>,
    pub navigated_away: Vec<Row>,
}

impl Network {
    /// The result as the Python's dict (`RESULT_KEYS`).
    #[must_use]
    pub fn value(&self) -> Value {
        let rows = |r: &[Row]| Value::List(r.iter().map(Row::value).collect());
        Value::Dict(vec![
            ("state".to_string(), Value::Str(self.state.clone())),
            ("reason".to_string(), Value::Str(self.reason.clone())),
            ("policy".to_string(), self.policy.clone().map_or(Value::Null, Value::Str)),
            ("origin".to_string(), self.origin.clone().map_or(Value::Null, Value::Str)),
            ("failures".to_string(), rows(&self.failures)),
            ("counted".to_string(), Value::Int(self.counted)),
            ("total".to_string(), Value::Int(self.total)),
            ("dropped".to_string(), Value::Int(self.dropped)),
            ("excused".to_string(), rows(&self.excused)),
            ("blocked".to_string(), rows(&self.blocked)),
            ("navigated_away".to_string(), rows(&self.navigated_away)),
        ])
    }
}

/// `netwatch.collect`: every in-scope request that failed, keyed and de-duplicated by `requestId`. `dropped` is the log's count of events lost
/// since the run's mark (`b.dropped_event_count()`); `secrets` are credential values typed in this run, removed from every url the result lists.
#[must_use]
pub fn collect(events: &[&EventData], dropped: u64, target_url: &str, policy: &str, optional: &[String], also_hosts: &[String], secrets: &[&str]) -> Network {
    let empty = |state: &str, reason: String| Network {
        state: state.to_string(),
        reason,
        policy: Some(policy.to_string()),
        origin: None,
        failures: vec![],
        counted: 0,
        total: 0,
        dropped: 0,
        excused: vec![],
        blocked: vec![],
        navigated_away: vec![],
    };
    if !consts::NETWORK_POLICIES.contains(&policy) {
        return empty("unverified:network", format!("unknown network policy {}; known: {}", pystr::str_repr(policy), consts::NETWORK_POLICIES.join(", ")));
    }
    let (requests, order) = fold(events);
    let (mut counted, mut failures, mut excused_rows, mut blocked, mut away) = (0_i64, Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for rid in &order {
        let entry = &requests[rid];
        if entry.blocked_by.as_deref() == Some(consts::IRIS_BLOCK_REASON) && entry.status.is_none() {
            // IRIS KILLED THIS REQUEST ITSELF: out of the denominator as well as out of `failures`, and LISTED
            blocked.push(Row { url: whole(entry.url.as_deref(), secrets), status: None, reason: "blocked by iris itself (Network.setBlockedURLs)".to_string() });
            continue;
        }
        if !in_scope(target_url, entry.url.as_deref(), policy, also_hosts) {
            continue;
        }
        if entry.own_navigation && entry.status.is_none() {
            away.push(Row { url: whole(entry.url.as_deref(), secrets), status: None, reason: "cancelled by iris's own navigation away from the page that had it in flight".to_string() });
            continue;
        }
        counted += 1;
        let status = entry.status;
        if excused(entry, optional) {
            excused_rows.push(Row { url: whole(entry.url.as_deref(), secrets), status: Some(status), reason: format!("declared optional, answered {}", status.map_or("None".to_string(), |s| s.to_string())) });
        } else if status.is_some_and(|s| s >= consts::NETWORK_BAD_STATUS) {
            failures.push(Row { url: whole(entry.url.as_deref(), secrets), status: Some(status), reason: format!("answered {}", status.unwrap_or(0)) });
        } else if let (Some(f), None) = (&entry.failure, status) {
            failures.push(Row { url: whole(entry.url.as_deref(), secrets), status: Some(None), reason: f.clone() });
        }
    }
    let origin = origin_of(target_url).1;
    let total = order.len() as i64;
    let dropped_n = i64::try_from(dropped).unwrap_or(i64::MAX);
    let mk = |state: &str, reason: String, failures: Vec<Row>, excused_rows: Vec<Row>, blocked: Vec<Row>, away: Vec<Row>| Network {
        state: state.to_string(),
        reason,
        policy: Some(policy.to_string()),
        origin: origin.clone(),
        failures,
        counted,
        total,
        dropped: dropped_n,
        excused: excused_rows,
        blocked,
        navigated_away: away,
    };
    if dropped > 0 && failures.is_empty() {
        // a run that dropped events cannot claim a clean network: the evidence it would need is the evidence it lost
        return mk("unverified:network", format!("{dropped} event(s) were dropped from the buffer, so iris cannot say the network was clean"), failures, excused_rows, blocked, away);
    }
    let path_list = |rows: &[Row]| rows.iter().take(3).map(|r| shown(r.url.as_deref().and_then(path_of).as_deref()).unwrap_or_else(|| "?".to_string())).collect::<Vec<_>>().join("; ");
    let mut reason;
    if failures.is_empty() {
        reason = format!("{counted} in-scope request(s), none failed");
        if !excused_rows.is_empty() {
            let mut codes: Vec<i64> = excused_rows.iter().filter_map(|r| r.status.flatten()).filter(|s| *s != 0).collect();
            codes.sort_unstable();
            codes.dedup();
            let codes = if codes.is_empty() { "absent".to_string() } else { codes.iter().map(i64::to_string).collect::<Vec<_>>().join("/") };
            reason.push_str(&format!(" ({} declared-optional {codes}{}: {})", excused_rows.len(), if excused_rows.len() == 1 { "" } else { "s" }, path_list(&excused_rows)));
        }
    } else {
        let first: Vec<String> = failures.iter().take(3).map(|f| format!("{} {}", shown(f.url.as_deref()).unwrap_or_else(|| "None".to_string()), f.reason)).collect();
        reason = format!("{} in-scope request(s) failed: {}", failures.len(), first.join("; "));
    }
    if !blocked.is_empty() {
        reason.push_str(&format!(" ({} request(s) iris itself blocked, not counted: {})", blocked.len(), path_list(&blocked)));
    }
    if !away.is_empty() {
        reason.push_str(&format!(" ({} request(s) iris's own navigation cancelled, not counted: {})", away.len(), path_list(&away)));
    }
    let state = if failures.is_empty() { "network-clean" } else { "fail:network" };
    mk(state, reason, failures, excused_rows, blocked, away)
}

const BLACKHOLE_TYPES: [&str; 10] = ["script", "stylesheet", "document", "font", "image", "media", "xhr", "fetch", "websocket", "other"];

fn kind_of(raw: Option<&str>) -> &'static str {
    let lowered = raw.map(pystr::lower).unwrap_or_default();
    BLACKHOLE_TYPES.iter().find(|k| **k == lowered).copied().unwrap_or("other")
}

/// A host iris's own resolver rule killed: `{host, types, count}`.
#[derive(Clone, Debug, PartialEq)]
pub struct BlackholedHost {
    pub host: String,
    pub types: Vec<(&'static str, i64)>,
    pub count: i64,
}

/// `netwatch.blackholed`: `(rows, omitted)`: the hosts iris's OWN resolver rule killed that the page asked for, busiest first (name breaks a
/// tie), at most `BLACKHOLED_MAX`. Not counted: the target's own host, a host this run was allowed to reach, a request iris blocked itself,
/// anything that failed for another reason.
#[must_use]
pub fn blackholed(events: &[&EventData], target_url: &str, also_hosts: &[String]) -> (Vec<BlackholedHost>, i64) {
    let (requests, order) = fold(events);
    let t_host = origin_of(target_url).1;
    let mut by_host: BTreeMap<String, BTreeMap<&'static str, i64>> = BTreeMap::new();
    for rid in &order {
        let e = &requests[rid];
        if e.failure.as_deref() != Some(consts::NAME_NOT_RESOLVED) || e.status.is_some() || e.blocked_by.as_deref() == Some(consts::IRIS_BLOCK_REASON) {
            continue;
        }
        let Some(host) = e.url.as_deref().and_then(|u| origin_of(u).1) else { continue };
        if Some(&host) == t_host.as_ref() || host_declared(&host, also_hosts) {
            continue;
        }
        *by_host.entry(host).or_default().entry(kind_of(e.kind.as_deref())).or_insert(0) += 1;
    }
    let mut ranked: Vec<(String, BTreeMap<&'static str, i64>)> = by_host.into_iter().collect();
    ranked.sort_by(|a, b| b.1.values().sum::<i64>().cmp(&a.1.values().sum::<i64>()).then_with(|| a.0.cmp(&b.0)));
    let max = consts::BLACKHOLED_MAX as usize;
    let rows = ranked
        .iter()
        .take(max)
        .map(|(host, kinds)| BlackholedHost {
            host: text::printable(host, Some(consts::BLACKHOLE_HOST_LIMIT as usize)).into_string(),
            types: BLACKHOLE_TYPES.iter().filter_map(|k| kinds.get(k).map(|n| (*k, *n))).collect(),
            count: kinds.values().sum(),
        })
        .collect();
    (rows, i64::try_from(ranked.len().saturating_sub(max)).unwrap_or(0))
}

/// `netwatch.blackholed_note`: the caveat for a verdict whose page asked for hosts iris killed, or "" when none.
#[must_use]
pub fn blackholed_note(rows: &[BlackholedHost], omitted: i64) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let named: Vec<String> = rows.iter().take(consts::BLACKHOLED_NAMED as usize).map(|r| format!("blackholed {} ({})", r.host, r.types.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(", "))).collect();
    let mut named = named.join(", ");
    let more = rows.len() as i64 - consts::BLACKHOLED_NAMED + omitted.max(0);
    if more > 0 {
        named.push_str(&format!(", and {more} more host(s)"));
    }
    format!("{named}: iris killed these itself, so the page may look degraded and this verdict does not say how it looks to a visitor; pass --allow-host HOST for a host the page needs, or --allow-all-hosts")
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_cdp::codec::dict;

    fn s(x: &str) -> Value {
        Value::Str(x.to_string())
    }
    fn net(method: &str, pairs: Vec<(&str, Value)>) -> EventData {
        EventData { method: method.to_string(), session: None, params: dict(pairs) }
    }
    fn sent(rid: &str, url: &str) -> EventData {
        net("Network.requestWillBeSent", vec![("requestId", s(rid)), ("request", dict(vec![("url", s(url))])), ("type", s("Fetch"))])
    }
    fn answered(rid: &str, status: i64) -> EventData {
        net("Network.responseReceived", vec![("requestId", s(rid)), ("response", dict(vec![("status", Value::Int(status))]))])
    }
    fn failed(rid: &str, why: &str) -> EventData {
        net("Network.loadingFailed", vec![("requestId", s(rid)), ("errorText", s(why))])
    }
    fn run(events: &[EventData], dropped: u64, policy: &str, optional: &[&str]) -> Network {
        let refs: Vec<&EventData> = events.iter().collect();
        let optional: Vec<String> = optional.iter().map(|s| (*s).to_string()).collect();
        collect(&refs, dropped, "http://127.0.0.1:8000/page", policy, &optional, &[], &[])
    }

    #[test]
    fn origins_are_normalised_and_a_data_uri_is_never_a_host() {
        assert_eq!(origin_of("https://X.example:443/a").1.as_deref(), Some("x.example"));
        assert_eq!(origin_of("https://x.example/").2.as_deref(), Some("443"));
        assert_eq!(origin_of("https://x.example:443/").2, origin_of("https://x.example/").2);
        assert_eq!(origin_of("http://u:p@[::1]:81/x"), (Some("http".into()), Some("::1".into()), Some("81".into())));
        assert_eq!(origin_of("data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg'/>"), (None, None, None));
        assert_eq!(origin_of("blob:http://x/1"), (None, None, None));
        assert_eq!(path_of("http://h/a/b?x=/c#f").as_deref(), Some("/a/b"));
        assert_eq!(path_of("http://h").as_deref(), Some("/"));
    }

    #[test]
    fn a_wildcard_host_covers_subdomains_and_never_the_apex_or_a_lookalike() {
        let a = |s: &str| vec![s.to_string()];
        assert!(host_declared("a.x", &a("*.x")) && host_declared("a.b.x", &a("*.x")));
        assert!(!host_declared("x", &a("*.x")));
        assert!(!host_declared("evil-example.com", &a("example.com")));
        assert!(host_declared("Example.com.", &a("example.com")));
    }

    #[test]
    fn a_same_origin_500_is_the_apps_fault_and_a_cross_origin_one_is_the_sandbox() {
        let ev = vec![sent("1", "http://127.0.0.1:8000/api"), answered("1", 500), sent("2", "http://cdn.example/x.js"), failed("2", "net::ERR_NAME_NOT_RESOLVED"), sent("3", "http://127.0.0.1:8000/ok"), answered("3", 200)];
        let n = run(&ev, 0, "target", &[]);
        assert_eq!((n.state.as_str(), n.counted, n.total), ("fail:network", 2, 3));
        assert_eq!(n.reason, "1 in-scope request(s) failed: http://127.0.0.1:8000/api answered 500");
        assert_eq!(run(&ev, 0, "open", &[]).failures.len(), 2, "open counts the sandbox's own kill too");
    }

    #[test]
    fn dropped_events_make_a_clean_run_unverified_and_a_failure_still_fails() {
        let clean = vec![sent("1", "http://127.0.0.1:8000/a"), answered("1", 200)];
        let n = run(&clean, 217, "target", &[]);
        assert_eq!(n.state, "unverified:network");
        assert_eq!(n.reason, "217 event(s) were dropped from the buffer, so iris cannot say the network was clean");
        let bad = vec![sent("1", "http://127.0.0.1:8000/a"), answered("1", 503)];
        assert_eq!(run(&bad, 217, "target", &[]).state, "fail:network");
    }

    #[test]
    fn an_unknown_policy_is_unverified_and_never_guessed_in() {
        let n = run(&[], 0, "everything", &[]);
        assert_eq!(n.state, "unverified:network");
        assert_eq!(n.reason, "unknown network policy 'everything'; known: local, target, open");
    }

    #[test]
    fn an_optional_404_is_excused_by_exact_path_and_a_500_never_is() {
        let ev = vec![sent("1", "http://127.0.0.1:8000/custom/theme_variant.css"), answered("1", 404), sent("2", "http://127.0.0.1:8000/api/delete?next=/custom/theme_variant.css"), answered("2", 404)];
        let n = run(&ev, 0, "target", &["/custom/theme_variant.css"]);
        assert_eq!((n.excused.len(), n.failures.len()), (1, 1), "a query string cannot carry the excuse");
        let five = vec![sent("1", "http://127.0.0.1:8000/custom/theme_variant.css"), answered("1", 500)];
        assert_eq!(run(&five, 0, "target", &["/custom/theme_variant.css"]).state, "fail:network");
        let clean = vec![sent("1", "http://127.0.0.1:8000/custom/theme_variant.css"), answered("1", 404)];
        let c = run(&clean, 0, "target", &["/custom/theme_variant.css"]);
        assert_eq!(c.reason, "1 in-scope request(s), none failed (1 declared-optional 404: /custom/theme_variant.css)");
    }

    #[test]
    fn a_redirect_does_not_inherit_the_waiver_of_the_path_it_started_at() {
        let ev = vec![sent("1", "http://127.0.0.1:8000/custom/theme_variant.css"), sent("1", "http://127.0.0.1:8000/fallback"), answered("1", 404)];
        let n = run(&ev, 0, "target", &["/fallback", "/custom/theme_variant.css"]);
        assert_eq!((n.excused.len(), n.failures.len()), (0, 1));
    }

    #[test]
    fn a_request_iris_blocked_itself_is_listed_and_counted_in_neither_list() {
        let ev = vec![
            sent("1", "http://127.0.0.1:8000/app.js"),
            net("Network.loadingFailed", vec![("requestId", s("1")), ("errorText", s("net::ERR_BLOCKED_BY_CLIENT")), ("blockedReason", s("inspector"))]),
            sent("2", "http://127.0.0.1:8000/csp.js"),
            net("Network.loadingFailed", vec![("requestId", s("2")), ("errorText", s("net::ERR_BLOCKED_BY_CSP")), ("blockedReason", s("csp"))]),
        ];
        let n = run(&ev, 0, "target", &[]);
        assert_eq!((n.blocked.len(), n.counted, n.failures.len()), (1, 1, 1), "the page's own CSP block stays a failure");
    }

    #[test]
    fn the_hosts_the_sandbox_killed_are_ranked_busiest_first_and_the_targets_own_is_not_among_them() {
        let mut ev = Vec::new();
        for (i, (url, kind)) in [("http://b.example/1.js", "Script"), ("http://a.example/1.js", "Script"), ("http://a.example/2.png", "Image"), ("http://127.0.0.1:8000/x", "Fetch")].iter().enumerate() {
            let rid = i.to_string();
            ev.push(net("Network.requestWillBeSent", vec![("requestId", s(&rid)), ("request", dict(vec![("url", s(url))])), ("type", s(kind))]));
            ev.push(failed(&rid, "net::ERR_NAME_NOT_RESOLVED"));
        }
        let refs: Vec<&EventData> = ev.iter().collect();
        let (rows, omitted) = blackholed(&refs, "http://127.0.0.1:8000/", &[]);
        assert_eq!(omitted, 0);
        assert_eq!(rows.iter().map(|r| (r.host.as_str(), r.count)).collect::<Vec<_>>(), vec![("a.example", 2), ("b.example", 1)]);
        assert_eq!(rows[0].types, vec![("script", 1), ("image", 1)]);
        assert!(blackholed_note(&rows, omitted).starts_with("blackholed a.example (script, image), blackholed b.example (script): iris killed these itself"));
        assert_eq!(blackholed_note(&[], 0), "");
    }
}
