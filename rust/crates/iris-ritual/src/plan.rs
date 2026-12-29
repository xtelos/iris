//! `preflight.plan` and `preflight.resolver_rule`: the browser's `--host-resolver-rules`, built ONCE so the flag Chrome receives and the rule a
//! verdict REPORTS (`resolver_rule`) are the same string and cannot drift apart.
//!
//! THE BLACKHOLE (T-04, T-05) is `MAP * ~NOTFOUND, EXCLUDE <host>`, the host taken from the target. Both rules once documented
//! were wrong, measured: `MAP * 127.0.0.1` CAUSES a 27 s hang (mapping a host does not change the port, so an external https asset becomes a
//! connect to a closed local port), and `MAP * ~NOTFOUND` alone stops the TARGET resolving too, so the capture is a blank error page at exit
//! 0, a false green. `EXCLUDE *.x` matches `a.x` and `a.b.x` and does not match `x`. `--allow-all-hosts` OMITS the flag entirely (a wildcard
//! `EXCLUDE *` would be a different and subtler thing: a rule Chrome matches against every hostname reads exactly like a strict one).
//!
//! An entry that would corrupt the clause syntax (a comma, whitespace) or that is not a hostname or one `*.` wildcard is DROPPED rather than
//! emitted: a rule Chrome cannot parse is not a weaker isolation, it is none, and it looks exactly like the strict one from outside.

use iris_session::chromeurl;
use iris_session::hostlist::{self, HostListError};
use iris_session::listing::shipped_row;
use iris_session::localprofiles::Table;
use iris_verdict::pystr;
use iris_verdict::Value;

use crate::pyurl;

/// The browser flag that carries the rule.
pub const FLAG: &str = "--host-resolver-rules=";

/// `profiles.LOCAL_HOSTS`.
const LOCAL_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1"];

/// What a profile declares about an origin: where it serves and which third-party hosts its app needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    pub host: String,
    pub port: i64,
    pub allow_hosts: Vec<String>,
    /// Declared by a LOCAL profile file (its widening is said in its own clause of a reason).
    pub local: bool,
}

/// The order `profiles._PROFILES` iterates (a dict, in its source's order), which `_effective` keeps and a lookup by origin walks: a local file that stands in for a shipped
/// profile of its name keeps that profile's place, so on a shared port the FIRST listed answers. The facts of each (host, port, `allow_hosts`) are read from
/// `iris_session::listing::SHIPPED_ROWS`, the one table (empty: iris ships no built-in profile).
const SHIPPED_ORDER: &[&str] = &[];

/// A shipped profile as an origin lookup reads it (`None` for a name that is not shipped).
fn shipped_served(name: &str) -> Option<Served> {
    let row = shipped_row(name)?;
    Some(Served { host: row.host.to_string(), port: i64::from(row.port), allow_hosts: row.allow_hosts.iter().map(|s| (*s).to_string()).collect(), local: false })
}

/// `profiles._effective()`: the shipped table with a local file's profile standing in for the shipped one of its name, then the local-only
/// profiles by name.
#[must_use]
pub fn effective_profiles(local: &Table) -> Vec<Served> {
    let mut out: Vec<Served> = Vec::new();
    for name in SHIPPED_ORDER {
        match local.profiles.get(*name) {
            Some(p) => out.push(Served { host: p.host.clone(), port: p.port, allow_hosts: p.allow_hosts.clone(), local: true }),
            None => out.extend(shipped_served(name)),
        }
    }
    for (name, p) in &local.profiles {
        if !SHIPPED_ORDER.contains(&name.as_str()) {
            out.push(Served { host: p.host.clone(), port: p.port, allow_hosts: p.allow_hosts.clone(), local: true });
        }
    }
    out
}

/// The profiles a lookup by origin walks for a run that NAMED one (`verify myapp`, `prove --repo myapp`, `profiles._NAMED_RUN`): the named profile first (a valid local file stands in for the
/// shipped profile of its name), then [`effective_profiles`]. `verify myapp` where `myapp.json` is on a shipped profile's port must use myapp's own list, not the
/// shipped profile's port-keyed exemption; a url-only run names nothing and keeps the shipped order. A name nothing answers to (or a sandbox spelling) adds nothing.
#[must_use]
pub fn entries_for(local: &Table, named: Option<&str>) -> Vec<Served> {
    let mut out: Vec<Served> = Vec::new();
    if let Some(name) = named {
        if let Some(p) = local.profiles.get(name) {
            out.push(Served { host: p.host.clone(), port: p.port, allow_hosts: p.allow_hosts.clone(), local: true });
        } else {
            out.extend(shipped_served(name));
        }
    }
    out.extend(effective_profiles(local));
    out
}

fn fold(host: &str) -> String {
    pystr::lower(host.trim_matches(pystr::is_space)).trim_end_matches('.').to_string()
}

/// `profiles._serves`.
fn serves(prof: &Served, host: &str, port: i64) -> bool {
    if prof.port != port {
        return false;
    }
    let prof_host = fold(&prof.host);
    if prof_host == host {
        return true;
    }
    LOCAL_HOSTS.contains(&prof_host.as_str()) && LOCAL_HOSTS.contains(&host)
}

/// `profiles._profile_for_origin` (without sandboxes, which the driver refuses by name before it gets here): the profile serving this
/// url's origin, or `None`. Never fails: a miss is the strict policy.
#[must_use]
pub fn profile_for_origin<'a>(url: &str, entries: &'a [Served]) -> Option<&'a Served> {
    let parsed = pyurl::urlparse(&chromeurl::unwrapped(url)).ok()?;
    let host = fold(&parsed.hostname().unwrap_or_default());
    let port = i64::from(parsed.port_or_default().ok()?);
    if host.is_empty() {
        return None;
    }
    entries.iter().find(|p| serves(p, &host, port))
}

/// `profiles.allow_hosts_for_url`.
#[must_use]
pub fn allow_hosts_for_url(url: &str, entries: &[Served]) -> Vec<String> {
    profile_for_origin(url, entries).map(|p| p.allow_hosts.clone()).unwrap_or_default()
}

/// `profiles.local_allow_hosts_for_url`: the part a LOCAL profile file declared.
#[must_use]
pub fn local_allow_hosts_for_url(url: &str, entries: &[Served]) -> Vec<String> {
    profile_for_origin(url, entries).filter(|p| p.local).map(|p| p.allow_hosts.clone()).unwrap_or_default()
}

/// `profiles._HOST_PATTERN`: `^(?:\*\.)?[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$`.
#[must_use]
pub fn host_pattern(s: &str) -> bool {
    let body = s.strip_prefix("*.").unwrap_or(s);
    let s_nl = body.strip_suffix('\n').unwrap_or(body); // `$` also matches before a final newline
    !s_nl.is_empty() && s_nl.split('.').all(|label| !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
}

/// C-32 (F-1 of P8-27's security review). `Some(sentence)` when the host of `url` (a wrapper peeled, as the preflight and the rule read it) holds
/// `*`, the wildcard of a host-resolver pattern. With the blackhole ON the rule builder would write `EXCLUDE <host>` with it, and `EXCLUDE *` spares
/// EVERY host, which turns the blackhole OFF while the verdict still says `blackhole: true`. With it OFF (`--allow-all-hosts`) no rule is built, but
/// the target is refused all the same: the Rust's preflight cannot resolve `*` the way glibc does for the Python, so letting it through would only
/// trade one difference for another, and a wildcard is no host a page can be at. NOTHING is dialled either way.
///
/// The frozen Python does NOT refuse it: `http://victim.localhost:PORT\\@*:PORT/` parses as host `*` (`urlparse` takes the userinfo to the last `@`),
/// glibc resolves `*` to loopback when a port is given, the preflight passes and the rule becomes `MAP * ~NOTFOUND, EXCLUDE *`. That is the
/// Python's, frozen and on the owner's list; the Rust answers `refused:scheme` for the `*` class by C-32, and it does so by construction, whatever
/// a resolver would say, so it never depends on a name failing to resolve.
///
/// NARROW ON PURPOSE: every other spelling follows the Python's own path and answers what the Python answers. A comma or a space in a host
/// (`a,b`, `a b`) already fails the preflight there (`unreachable`) and the rule builder never sees it (it drops such a host to `MAP * ~NOTFOUND`
/// with no `EXCLUDE`); a backslash or `%2A` names nothing a resolver can find. `urlparse` cannot put a `?` in a host (it ends the netloc).
/// A different state for an input the Python already answers safely would be an Exact difference for nothing.
#[must_use]
pub fn unsafe_host(url: &str, blackhole: bool) -> Option<String> {
    let parsed = pyurl::urlparse(&chromeurl::unwrapped(url)).ok()?;
    let host = parsed.hostname()?;
    if !host.contains('*') {
        return None;
    }
    let shown = pystr::str_repr(iris_verdict::text::printable(&host, Some(60)).as_str());
    Some(if blackhole {
        format!("the target's host {shown} holds `*`, which a browser host-resolver rule reads as a wildcard: the blackhole's `EXCLUDE <host>` would become `EXCLUDE *` and turn the blackhole off, so iris refuses it, and nothing was dialled")
    } else {
        format!("the target's host {shown} holds `*`, a wildcard and not a name a page can be at: iris refuses a wildcard host as a target (no resolver rule is built under --allow-all-hosts, but the target is refused all the same), and nothing was dialled")
    })
}

/// `preflight.resolver_rule(url, allow_hosts)`.
#[must_use]
pub fn resolver_rule(url: &str, allow_hosts: &[String]) -> String {
    let url = chromeurl::unwrapped(url);
    let Ok(parsed) = pyurl::urlparse(&url) else { return "MAP * ~NOTFOUND".to_string() };
    let host = parsed.hostname();
    let Some(host) = host.filter(|h| parsed.scheme != "file" && !h.is_empty()) else { return "MAP * ~NOTFOUND".to_string() };
    if host.contains(',') || host.chars().any(pystr::is_space) {
        return "MAP * ~NOTFOUND".to_string();
    }
    let mut rule = format!("MAP * ~NOTFOUND, EXCLUDE {host}");
    let mut seen = vec![host];
    for extra in allow_hosts {
        if extra.is_empty() || extra.contains(',') || extra.chars().any(pystr::is_space) || !host_pattern(extra) || seen.contains(extra) {
            continue;
        }
        seen.push(extra.clone());
        rule.push_str(&format!(", EXCLUDE {extra}"));
    }
    rule
}

/// The plan: the browser flags, the rule they carry (`None`: no flag), and the effective allowlist the verdict counts failures on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub args: Vec<String>,
    pub rule: Option<String>,
    pub effective: Vec<String>,
    /// D-14: the sandbox this plan's rule points the browser at (`sandbox::plan_run` sets it, and it is the ONE place that does). A launch that takes `args` from a plan takes
    /// the pin from the same value, so a door cannot build the rule and forget the certificate store and the leaf check (`sandbox_pin::arm`).
    pub pin: Option<iris_script::sandboxes::Sandbox>,
}

/// `preflight.plan(url, blackhole, allow_hosts, allow_internal)`. `Err` is the refusal `hostlist.check` raises (a list that would widen to
/// everything, an internal name without its second opt-in): no rule is ever built from an unchecked host.
pub fn plan(url: &str, blackhole: bool, allow_hosts: &[String], allow_internal: bool, profiles: &[Served]) -> Result<Plan, HostListError> {
    let value = Value::List(allow_hosts.iter().map(|h| Value::Str(h.clone())).collect());
    let call = hostlist::check(&value, allow_internal, if blackhole { Some(hostlist::MAX_ENTRIES) } else { None })?;
    let url = chromeurl::unwrapped(url);
    let hosts = hostlist::merge(&[&allow_hosts_for_url(&url, profiles), &call]);
    if !blackhole {
        return Ok(Plan { args: Vec::new(), rule: None, effective: hosts, pin: None });
    }
    let rule = resolver_rule(&url, &hosts);
    Ok(Plan { args: vec![format!("{FLAG}{rule}")], rule: Some(rule), effective: hosts, pin: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_blackhole_spares_the_target_and_nothing_else() {
        assert_eq!(resolver_rule("http://127.0.0.1:3000/x", &[]), "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1");
        assert_eq!(resolver_rule("file:///etc/hostname", &[]), "MAP * ~NOTFOUND");
        assert_eq!(resolver_rule("data:text/html,x", &[]), "MAP * ~NOTFOUND");
        assert_eq!(resolver_rule("view-source:http://h.test/", &[]), "MAP * ~NOTFOUND, EXCLUDE h.test");
    }

    #[test]
    fn a_wildcard_entry_is_kept_and_a_corrupting_or_loose_one_is_dropped() {
        let hosts: Vec<String> = ["*.cdn.example", "a,b", "x y", "*", "**", "*.*", "h.test", "*.cdn.example"].iter().map(ToString::to_string).collect();
        assert_eq!(resolver_rule("http://h.test/", &hosts), "MAP * ~NOTFOUND, EXCLUDE h.test, EXCLUDE *.cdn.example");
        assert!(host_pattern("*.clerk.accounts.dev") && !host_pattern("*.*") && !host_pattern("a..b") && !host_pattern(""));
    }

    #[test]
    fn only_a_host_with_a_star_in_it_is_refused() {
        // C-32: F-1's url is host `*` to `urlparse`
        for url in ["http://victim.localhost:8080\\@*:8080/", "http://*/", "http://a*b.test/", "http://*.localhost/", "view-source:http://*:80/", "http://u:p@*/"] {
            assert!(unsafe_host(url, true).is_some() && unsafe_host(url, false).is_some(), "{url}");
        }
        // everything else follows the Python's own path and answers what the Python answers
        for url in [
            "http://a,b/", "http://a b/", "http://a\\b/", "http://%2A/", "http://localhost:3000/", "http://127.0.0.1:1/x", "http://[::1]:3000/", "http://[fe80::1%eth0]:80/",
            "http://a_b.test/", "http://h-1.test./", "http://\u{e9}.test/", "data:text/html,x", "file:///etc/hostname", "http:///x", "http://a?b*c/",
        ] {
            assert!(unsafe_host(url, true).is_none() && unsafe_host(url, false).is_none(), "{url}");
        }
    }

    #[test]
    fn allow_all_hosts_omits_the_flag_entirely() {
        let p = plan("http://h.test/", false, &[], false, &[]).unwrap();
        assert_eq!((p.args.is_empty(), p.rule), (true, None));
        let p = plan("http://h.test/", true, &[], false, &[]).unwrap();
        assert_eq!(p.args, vec!["--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE h.test".to_string()]);
    }

    #[test]
    fn a_profile_file_widens_its_own_origin_only() {
        let mut table = Table { dir: String::new(), state: "ok", note: None, profiles: Default::default(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false };
        table.profiles.insert(
            "demo".to_string(),
            iris_session::localprofiles::Profile { name: "demo".into(), port: 3000, host: "localhost".into(), allow_hosts: vec!["*.cdn.example".into()], ..Default::default() },
        );
        let entries = effective_profiles(&table);
        assert_eq!(allow_hosts_for_url("http://localhost:3000/", &entries), vec!["*.cdn.example".to_string()]);
        assert_eq!(allow_hosts_for_url("http://127.0.0.1:3000/", &entries), vec!["*.cdn.example".to_string()]);
        assert!(allow_hosts_for_url("http://localhost:3001/", &entries).is_empty());
        // and with no file iris ships no profile to widen anything
        let none = effective_profiles(&Table { dir: String::new(), state: "absent", note: None, profiles: Default::default(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false });
        assert!(allow_hosts_for_url("http://localhost:3000/", &none).is_empty());
    }
}
