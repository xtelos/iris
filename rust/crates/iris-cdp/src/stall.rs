//! `Browser.in_flight` and `Browser._stall_note` (`iris/browser.py`): who iris was still waiting on when a load gave up.
//!
//! A load timeout whose reason names no cause is a reason nobody can act on, and this one has a specific and common cause: with the resolver blackhole OFF
//! (`iris shoot --allow-all-hosts`) ONE half-dead third-party host that accepts a connection and never answers holds the page short of `readyState`
//! `complete` for the full timeout. The pending urls are already in the browser's own event buffer when the wait gives up, so naming them costs nothing:
//! no pending request, no note, the same message as before.

use std::sync::Arc;

use crate::codec::Value;
use crate::log::EventData;

/// `_MAX_STALLED_HOSTS`: how many hosts the note names before it says "and N more".
pub const MAX_STALLED_HOSTS: usize = 5;

/// `Browser.in_flight`: the urls that started and never finished, in the order they started. A request is in flight when a `Network.requestWillBeSent` was seen
/// for its requestId and neither `loadingFinished` nor `loadingFailed` was; `responseReceived` is deliberately not terminal (headers are not a body). A redirect
/// re-fires `requestWillBeSent` under the SAME requestId: the request keeps its first place and the later url wins. A request with no id, or a url that is not a
/// non-empty string, is not recorded.
#[must_use]
pub fn in_flight(events: &[Arc<EventData>]) -> Vec<String> {
    let mut started: Vec<(String, String)> = Vec::new();
    let mut done: std::collections::HashSet<String> = std::collections::HashSet::new();
    for e in events {
        let Some(rid) = e.params.get("requestId").and_then(Value::as_str).filter(|r| !r.is_empty()) else { continue };
        match e.method.as_str() {
            "Network.requestWillBeSent" => {
                let url = e.params.get("request").and_then(|r| r.get("url")).and_then(Value::as_str).filter(|u| !u.is_empty());
                if let Some(url) = url {
                    match started.iter_mut().find(|(r, _)| r == rid) {
                        Some(slot) => slot.1 = url.to_string(),
                        None => started.push((rid.to_string(), url.to_string())),
                    }
                }
            }
            "Network.loadingFinished" | "Network.loadingFailed" => {
                done.insert(rid.to_string());
            }
            _ => {}
        }
    }
    started.into_iter().filter(|(r, _)| !done.contains(r)).map(|(_, u)| u).collect()
}

/// `Browser._stall_note`: `; N request(s) were still in flight when iris gave up, from HOST, HOST (first: URL)`, or empty when nothing was pending. The urls are
/// printed as Chrome gave them (the Python applies no truncation or escaping here).
#[must_use]
pub fn stall_note(events: &[Arc<EventData>]) -> String {
    let pending = in_flight(events);
    let Some(first) = pending.first() else { return String::new() };
    let mut hosts: Vec<&str> = Vec::new();
    for url in &pending {
        let after = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
        let authority = after.split_once('/').map_or(after, |(a, _)| a);
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    let mut named = hosts.iter().take(MAX_STALLED_HOSTS).copied().collect::<Vec<_>>().join(", ");
    if hosts.len() > MAX_STALLED_HOSTS {
        named.push_str(&format!(" and {} more", hosts.len() - MAX_STALLED_HOSTS));
    }
    format!("; {} request(s) were still in flight when iris gave up, from {named} (first: {first})", pending.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::dict;

    fn ev(method: &str, rid: &str, url: Option<&str>) -> Arc<EventData> {
        let mut pairs = vec![("requestId", Value::Str(rid.to_string()))];
        if let Some(u) = url {
            pairs.push(("request", dict(vec![("url", Value::Str(u.to_string()))])));
        }
        Arc::new(EventData { method: method.to_string(), session: None, params: dict(pairs) })
    }

    #[test]
    fn nothing_pending_is_no_note() {
        assert_eq!(stall_note(&[]), "");
        let evs = [ev("Network.requestWillBeSent", "1", Some("http://a/")), ev("Network.loadingFinished", "1", None)];
        assert_eq!(stall_note(&evs), "");
    }

    #[test]
    fn the_note_counts_requests_names_each_host_once_and_the_first_url() {
        let evs = [
            ev("Network.requestWillBeSent", "1", Some("http://127.0.0.1:8000/page")),
            ev("Network.loadingFinished", "1", None),
            ev("Network.requestWillBeSent", "2", Some("http://u:p@127.0.0.1:9000/x.png?a=1")),
            ev("Network.responseReceived", "2", None),
            ev("Network.requestWillBeSent", "3", Some("http://127.0.0.1:9000/y.png")),
            ev("Network.requestWillBeSent", "4", Some("https://cdn.example.invalid")),
            ev("Network.loadingFailed", "9", None),
        ];
        assert_eq!(
            stall_note(&evs),
            "; 3 request(s) were still in flight when iris gave up, from 127.0.0.1:9000, cdn.example.invalid (first: http://u:p@127.0.0.1:9000/x.png?a=1)"
        );
    }

    #[test]
    fn a_redirect_keeps_its_place_and_takes_the_later_url_and_more_than_five_hosts_say_how_many_more() {
        let mut evs = vec![ev("Network.requestWillBeSent", "1", Some("http://first/"))];
        evs.push(ev("Network.requestWillBeSent", "1", Some("http://after-redirect/")));
        for n in 2..=7 {
            evs.push(ev("Network.requestWillBeSent", &n.to_string(), Some(&format!("http://h{n}/"))));
        }
        assert_eq!(in_flight(&evs)[0], "http://after-redirect/");
        assert_eq!(
            stall_note(&evs),
            "; 7 request(s) were still in flight when iris gave up, from after-redirect, h2, h3, h4, h5 and 2 more (first: http://after-redirect/)"
        );
    }

    #[test]
    fn a_request_with_no_id_or_an_empty_url_is_not_recorded() {
        let evs = [ev("Network.requestWillBeSent", "", Some("http://a/")), ev("Network.requestWillBeSent", "1", Some(""))];
        assert_eq!(stall_note(&evs), "");
    }
}
