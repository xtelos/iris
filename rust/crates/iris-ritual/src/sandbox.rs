//! A sandbox copy of a remote profile, as a RUN sees it (P8-32 slice C): which declared sandbox serves a URL (`profiles.sandbox_for_url`), that the URL is
//! exactly the sandbox's origin (`profiles.require_origin`), and the browser flags that point the target host at the sandbox's loopback address.
//!
//! A sandbox is reached through a loopback port forward and its certificate is pinned, so the real remote host is not meant to be contacted for it: the TCP connect
//! goes to the declared loopback literal and the browser is told to MAP the host name there (an `EXCLUDE` would send the name to real DNS: Chrome applies
//! `EXCLUDE` before any `MAP`). A URL on the remote host that no valid entry claims is REFUSED, never handed to the plain path.
//!
//! **The Rust does not use the frozen Python's certificate flag (D-14, `sandbox_trust.rs`, `sandbox_pin.rs`).** The Python tells Chrome
//! `--ignore-certificate-errors-spki-list=<hash>`, which matches ANY certificate the server sends, not only the leaf, and checks the handshake signature against the
//! leaf alone, so a party that holds the PUBLIC pinned certificate can append it to a chain of its own and pass, for any host (`iris/preflight.py:292-294` says
//! "trusted by ONE key" and is not edited: `iris/` is frozen until P8-56). A pinned run here passes NO certificate flag: [`crate::sandbox_trust`] builds a private
//! certificate store that ADDS the pinned certificate to Chrome's own public roots, Chrome verifies every connection against them, host name included, and [`crate::sandbox_pin::Check`] holds the document's certificate against the pin. A wildcard `--allow-host` that covers
//! the remote host adds an `EXCLUDE` that Chrome applies before the `MAP`, which sends the name to real DNS, and the pinned certificate is trusted for every host, so a
//! pinned run refuses `--allow-all-hosts` and every `--allow-host` but the remote host's own name before anything is dialled ([`args`] refuses them too, so the flags
//! are never built).

use std::net::IpAddr;

use iris_script::sandboxes::{self, Sandbox, SandboxError};
use iris_session::chromeurl;
use iris_session::listing::{remote_bases, Base};
use iris_session::shipped::is_remote_host;

use crate::plan;
use crate::pyurl;

/// `profiles._host_key`: the form the EXACT host compares use: lower case, no space or brackets, no trailing dot.
#[must_use]
pub fn host_key(host: &str) -> String {
    iris_verdict::pystr::lower(host.trim_matches(iris_verdict::pystr::is_space).trim_matches(|c| c == '[' || c == ']')).trim_end_matches('.').to_string()
}

/// `profiles._fold`: `host_key`, then a non-ASCII name folded through the IDNA codec to the ASCII name a resolver would see. A name the codec rejects
/// keeps its plain form. Pure string work: no DNS.
fn fold(host: &str) -> String {
    let h = host_key(host);
    if h.is_empty() || h.is_ascii() {
        return h;
    }
    crate::idna::idna(&h).trim_end_matches('.').to_string()
}

/// `profiles._spells`: is the normalised `host` a way of writing the normalised `dev_host`? The full name, the bare first label (this box's DNS search domain
/// completes it to the real host), and the first label plus any suffix of the remote host's domain.
fn spells(host: &str, dev_host: &str) -> bool {
    if host == dev_host {
        return true;
    }
    let Some((first, domain)) = dev_host.split_once('.') else { return false };
    if dev_host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let (head, rest) = host.split_once('.').map_or((host, ""), |(h, r)| (h, r));
    head == first && (rest.is_empty() || domain == rest || domain.ends_with(&format!(".{rest}")))
}

/// `profiles._origin(url)`: `(host, port)` the way `allow_hosts_for_url` compares: `None` host when there is none to speak of; a host with an unreadable port
/// is `(Some(host), None)`, which is what lets a claim refuse it instead of reading "I cannot read the port" as "not a remote-host URL".
fn origin(url: &str) -> (Option<String>, Option<i64>) {
    let Ok(u) = pyurl::urlparse(&chromeurl::unwrapped(url)) else { return (None, None) };
    let host = host_key(&u.hostname().unwrap_or_default());
    let port = match u.port() {
        Ok(p) => Some(i64::from(p.filter(|p| *p != 0).unwrap_or(if u.scheme == "https" { 443 } else { 80 }))),
        Err(_) => None,
    };
    ((!host.is_empty()).then_some(host), port)
}

/// `profiles.sandbox_for_url(url)` with the run's own pin: the sandbox serving this URL's origin, `None` for a URL that is not on the remote host (or is the
/// shipped origin), or the refusal. Inside a run that resolved a sandbox the pin answers for its own origin without reading the file, and every OTHER origin
/// of that host raises.
///
/// # Errors
/// The `SandboxError` the Python raises.
pub fn for_url(url: &str, run: Option<&Sandbox>, sandboxes_file: &str) -> Result<Option<Sandbox>, SandboxError> {
    let (Some(host), port) = origin(url) else { return Ok(None) };
    let served: Vec<Base> = remote_bases(sandboxes_file).into_iter().filter(|b| spells(&fold(&host), &fold(&b.host))).collect();
    if served.is_empty() {
        return Ok(None);
    }
    if let Some(run) = run {
        if served.iter().any(|b| b.name == run.base) {
            if port == Some(run.port) {
                return Ok(Some(run.clone()));
            }
            return Err(sandboxes::other_origin_error(run, &run.base_host, url));
        }
    }
    if served.iter().any(|b| port == Some(b.port)) {
        return Ok(None);
    }
    sandboxes::claim(url, &host, port, &served[0], sandboxes_file).map(Some)
}

/// `profiles.require_origin(prof, url)`: refuse unless `url` is EXACTLY the origin of the sandbox copy (scheme, host with case and a trailing dot ignored, port):
/// the URL with the port dropped is the REAL remote host, and a session or a login launched there would load it.
///
/// # Errors
/// The `SandboxError` the Python raises.
pub fn require_origin(sbx: &Sandbox, url: &str) -> Result<(), SandboxError> {
    let (host, port) = origin(url);
    let scheme = pyurl::urlparse(url).ok().map(|u| iris_verdict::pystr::lower(&u.scheme));
    if (scheme.as_deref(), host.as_deref(), port) != (Some(sbx.base_scheme.as_str()), Some(host_key(&sbx.base_host).as_str()), Some(sbx.port)) {
        return Err(SandboxError(format!(
            "{} serves {}://{}:{} and the URL {} is not that origin; a sandbox repo only ever loads its own sandbox, and the same host name on another port is the real remote host",
            sandboxes::quoted(&format!("{}@{}", sbx.base, sbx.name), 40),
            sbx.base_scheme,
            sandboxes::quoted(&sbx.base_host, 60),
            sbx.port,
            sandboxes::quoted(url, 120)
        )));
    }
    Ok(())
}

/// `preflight.sandbox_args(url, sbx, allow_hosts, blackhole)`: `(chrome flags, the --host-resolver-rules value)`. The target host is MAPPED to the sandbox's
/// loopback address and every other host is blackholed as `plan::resolver_rule` would. The Python's second flag, the SPKI list, is NOT emitted (D-14): the
/// browser trusts the pinned certificate through its private certificate store instead, and the one flag returned is the resolver rule.
///
/// # Errors
/// The `SandboxError` when the host is not the host the sandbox's base profile serves, or the blackhole rule cannot be built: a refusal is the safe direction
/// (no flags means no browser).
pub fn args(url: &str, sbx: &Sandbox, allow_hosts: &[String], blackhole: bool) -> Result<(Vec<String>, String), SandboxError> {
    let url = chromeurl::unwrapped(url);
    let host = pyurl::urlparse(&url).ok().and_then(|u| u.hostname());
    let base_is_remote = is_remote_host(&sbx.base_host);
    let ok = match (base_is_remote, &host) {
        (true, Some(h)) => !h.is_empty() && host_key(h) == host_key(&sbx.base_host) && plan::host_pattern(h),
        _ => false,
    };
    let (Some(host), true) = (host, ok) else {
        let shown = pyurl::urlparse(&url).ok().and_then(|u| u.hostname()).unwrap_or_default();
        return Err(SandboxError(format!("sandbox {} serves the host its base profile names, not {}", sandboxes::quoted(&sbx.name, 32), sandboxes::quoted(&shown, 60))));
    };
    // D-14: a pin that vouches for every host (`--allow-all-hosts`), or whose host an allow entry sends to real DNS, is refused before a flag is built
    if let Some(why) = crate::sandbox_pin::policy(sbx, blackhole, allow_hosts) {
        return Err(SandboxError(why));
    }
    let target = if sbx.connect.contains(':') { format!("[{}]", sbx.connect) } else { sbx.connect.clone() };
    let mut rule = format!("MAP {host} {target}");
    if blackhole {
        let plain = plan::resolver_rule(&url, allow_hosts);
        let head = format!("MAP * ~NOTFOUND, EXCLUDE {host}");
        let Some(tail) = plain.strip_prefix(&head) else {
            return Err(SandboxError(format!("could not build the blackhole rule for {}", sandboxes::quoted(&host, 60))));
        };
        rule.push_str(", MAP * ~NOTFOUND");
        rule.push_str(tail);
    }
    Ok((vec![format!("{}{rule}", plan::FLAG)], rule))
}

/// `preflight.check(url)` for a run that may have resolved a sandbox: the plain probe for a URL that is no sandbox's, the pinned probe (the connect goes to the
/// loopback literal, an `https` handshake trusts only `ca_file`) for one a sandbox serves, and `sandbox refused: ...` for a remote-host URL no valid entry claims
/// (absence is a reported state, and the real remote host is never dialled).
///
/// # Errors
/// The `ValueError` the Python's `urlparse` raises for a target it cannot parse.
pub fn preflight(url: &str, timeout: std::time::Duration, run: Option<&Sandbox>, sandboxes_file: &str) -> Result<crate::preflight::Preflight, pyurl::ValueError> {
    let target = chromeurl::unwrapped(url);
    match for_url(&target, run, sandboxes_file) {
        Ok(None) => crate::preflight::check(url, timeout),
        Ok(Some(sbx)) => match sbx.connect.parse::<IpAddr>() {
            Ok(connect) => crate::preflight::check_sandbox(url, timeout, &crate::preflight::SandboxPin { name: &sbx.name, connect, ca_file: std::path::Path::new(&sbx.ca_file) }),
            Err(_) => crate::preflight::check_refused(url, timeout, &format!("sandbox {}: connect must be a loopback IP literal", sandboxes::quoted(&sbx.name, 32))),
        },
        Err(e) => crate::preflight::check_refused(url, timeout, &e.0),
    }
}

/// `preflight.plan(url, blackhole, allow_hosts, allow_internal)` for a run that may have resolved a sandbox: the one place the rule is built, so the flag the
/// browser receives and the rule a verdict REPORTS are one string. `Err` is the exception text the Python's `cli._repeat` words as `this run raised ...`.
///
/// # Errors
/// `HostListError: ...` or `SandboxError: ...`.
pub fn plan_run(url: &str, blackhole: bool, allow_hosts: &[String], allow_internal: bool, entries: &[plan::Served], run: Option<&Sandbox>, sandboxes_file: &str) -> Result<plan::Plan, String> {
    let plain = plan::plan(url, blackhole, allow_hosts, allow_internal, entries).map_err(|e| format!("HostListError: {}", e.0))?;
    let unwrapped = chromeurl::unwrapped(url);
    match for_url(&unwrapped, run, sandboxes_file).map_err(|e| format!("SandboxError: {}", e.0))? {
        None => Ok(plain),
        Some(sbx) => {
            // A sandbox copy declares no list of its own (the base profile's is empty), and no profile serves a sandbox origin (a different port of the remote host),
            // so the plain plan's effective list is the call's alone: exactly `merge(sbx.allow_hosts, call)`.
            let hosts = plain.effective;
            let (args, rule) = args(&unwrapped, &sbx, &hosts, blackhole).map_err(|e| format!("SandboxError: {}", e.0))?;
            Ok(plan::Plan { args, rule: Some(rule), effective: hosts, pin: Some(sbx) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin() -> Sandbox {
        Sandbox { name: "p5".into(), base: "remote-demo".into(), base_host: "remote-demo.example.test".into(), base_scheme: "https".into(), port: 9443, connect: "127.0.0.1".into(), ca_file: "/x/ca.pem".into(), spki: "A".repeat(43) + "=" }
    }

    #[test]
    fn every_spelling_of_a_profiles_host_is_that_host_and_nothing_else_is() {
        let dev = fold("remote-demo.example.test");
        for h in ["remote-demo.example.test", "REMOTE-DEMO.example.test.", "remote-demo", "remote-demo.test"] {
            assert!(spells(&fold(h), &dev), "{h}");
        }
        for h in ["localhost", "example.com", "remote-demo2.example.test", "xremote-demo", "example.test", "remote-demo.example", "remote-demo.net", ""] {
            assert!(!spells(&fold(h), &dev), "{h}");
        }
    }

    #[test]
    fn with_no_remote_profile_no_url_is_a_sandbox_origin_and_nothing_is_refused_for_its_host() {
        // iris ships no profile: with no profile file there is no remote host, so a URL on any host is none of a sandbox's
        assert_eq!(for_url("https://remote-demo.example.test/app/", None, "/nonexistent/sandboxes.json"), Ok(None));
        assert_eq!(for_url("http://localhost:9443/", None, "/nonexistent/sandboxes.json"), Ok(None));
    }

    #[cfg(unix)]
    #[test]
    fn a_dev_host_url_nothing_claims_is_refused_never_dialled() {
        let c = Cfg::bare("noclaim");
        let e = for_url("https://remote-demo.example.test:9443/", None, &c.file()).unwrap_err();
        assert!(e.0.contains("is on the remote host") && e.0.contains("no sandboxes are declared"), "{}", e.0);
        let e = for_url("https://remote-demo.example.test:99999/", None, &c.file()).unwrap_err();
        assert!(e.0.contains("a URL whose port cannot be read is refused rather than dialled"), "{}", e.0);
    }

    #[cfg(unix)]
    #[test]
    fn a_run_that_resolved_a_sandbox_answers_for_its_own_origin_and_refuses_every_other() {
        let c = Cfg::new("runpin");
        let run = pin();
        let own = for_url("https://remote-demo.example.test:9443/x", Some(&run), &c.file()).unwrap();
        assert_eq!(own, Some(run.clone()));
        let e = for_url("https://remote-demo.example.test/app/", Some(&run), &c.file()).unwrap_err();
        assert!(e.0.contains("another origin of that host") && e.0.contains("the real remote host included"), "{}", e.0);
        assert_eq!(for_url("http://localhost:9443/", Some(&run), &c.file()), Ok(None), "a host that is not the remote host is not the pin's business");
    }

    #[test]
    fn the_origin_a_pin_serves_is_exact_in_scheme_host_and_port() {
        let run = pin();
        assert!(require_origin(&run, "https://remote-demo.example.test:9443/a").is_ok());
        assert!(require_origin(&run, "https://REMOTE-DEMO.example.test.:9443/a").is_ok());
        for bad in ["http://remote-demo.example.test:9443/", "https://remote-demo.example.test:443/", "https://remote-demo:9443/", "https://other.example:9443/"] {
            assert!(require_origin(&run, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_flags_map_the_host_to_the_loopback_and_carry_no_certificate_flag() {
        let run = pin();
        let url = "https://remote-demo.example.test:9443/app/";
        let (args, rule) = args(url, &run, &[], true).unwrap();
        assert_eq!(rule, "MAP remote-demo.example.test 127.0.0.1, MAP * ~NOTFOUND");
        assert_eq!(args, vec![format!("--host-resolver-rules={rule}")]);
        assert!(args.iter().all(|a| !a.contains("ignore-certificate-errors")), "D-14: no certificate flag of any kind, the browser verifies against its private store: {args:?}");
        let refused = super::args(url, &run, &["*.cdn.example".to_string()], false).unwrap_err();
        assert!(refused.0.contains("--allow-all-hosts would let that pin vouch for every host"), "D-14: a pin never rides with --allow-all-hosts: {}", refused.0);
        let covering = super::args(url, &run, &["*.example.test".to_string()], true).unwrap_err();
        assert!(covering.0.contains("covers that name"), "D-14: a wildcard that covers the remote host is refused: {}", covering.0);
        let (_, exact) = super::args(url, &run, &["remote-demo.example.test".to_string()], true).unwrap();
        assert_eq!(exact, "MAP remote-demo.example.test 127.0.0.1, MAP * ~NOTFOUND", "the host's own name is deduplicated and harmless");
        let far = super::args(url, &run, &["*.cdn.example".to_string()], true).unwrap_err();
        assert!(far.0.contains("would let that pin vouch for another host's connections"), "D-14 review: the flag is browser-wide, so an allow-host that is not the remote host is refused: {}", far.0);
        let v6 = Sandbox { connect: "::1".into(), ..run.clone() };
        assert!(super::args(url, &v6, &[], true).unwrap().1.starts_with("MAP remote-demo.example.test [::1], "));
        assert!(super::args("https://example.com:9443/", &run, &[], true).is_err(), "a host that is not the base profile's is refused, never emitted");
    }

    #[cfg(unix)]
    #[test]
    fn a_run_that_resolved_a_sandbox_plans_the_sandboxs_flags_and_rule_and_refuses_an_allow_list_that_is_not_its_own_host() {
        // `plan_run` is what the one-shot driver reads: the flags that reach Chrome, the resolver rule the result reports and the effective allow-list
        let c = Cfg::new("planrun");
        let run = pin();
        let url = "https://remote-demo.example.test:9443/app/";
        let plan = plan_run(url, true, &[], false, &[], Some(&run), &c.file()).unwrap();
        let rule = "MAP remote-demo.example.test 127.0.0.1, MAP * ~NOTFOUND";
        assert_eq!(plan.rule.as_deref(), Some(rule));
        assert_eq!(plan.args, vec![format!("--host-resolver-rules={rule}")]);
        assert!(plan.effective.is_empty(), "the allow-list the result reports is the call's, and a pinned run takes none");
        let own = plan_run(url, true, &["remote-demo.example.test".to_string()], false, &[], Some(&run), &c.file()).unwrap();
        assert_eq!(own.rule.as_deref(), Some(rule), "the remote host's own name is deduplicated");
        let far = plan_run(url, true, &["*.cdn.example".to_string()], false, &[], Some(&run), &c.file()).unwrap_err();
        assert!(far.contains("would let that pin vouch for another host's connections"), "{far}");
        // a URL that no sandbox serves plans as the plain run does: the blackhole, no pin, no mapping
        let plain = plan_run("http://localhost:9443/", true, &[], false, &[], Some(&run), &c.file()).unwrap();
        assert!(plain.args.iter().all(|a| !a.contains("127.0.0.1")), "{:?}", plain.args);
    }

    /// A private configuration directory with a guarded REMOTE profile file (`remote-demo`, https on the `.test` host) and a sandbox `p5` declared for it.
    #[cfg(unix)]
    struct Cfg(std::path::PathBuf);

    #[cfg(unix)]
    impl Cfg {
        fn new(tag: &str) -> Cfg {
            let c = Cfg::bare(tag);
            std::fs::write(
                c.0.join("iris/sandboxes.json"),
                format!(r#"{{"p5": {{"base": "remote-demo", "port": 18443, "spki": "{}", "ca_file": "{}"}}}}"#, "A".repeat(43) + "=", c.0.join("ca.pem").display()),
            )
            .unwrap();
            c
        }

        /// The same directory with the profile file and NO `sandboxes.json`: a host nobody has declared a sandbox for.
        fn bare(tag: &str) -> Cfg {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
            let root = std::env::temp_dir().join(format!("iris-sbxrun-{tag}-{}-{n:08x}", std::process::id()));
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root.join("iris/profiles")).unwrap();
            std::fs::write(root.join("ca.pem"), "x").unwrap();
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join("iris/profiles/remote-demo.json")).unwrap();
            std::io::Write::write_all(
                &mut f,
                br#"{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/app/"], "scheme": "https", "host": "remote-demo.example.test", "remote": true}"#,
            )
            .unwrap();
            Cfg(root)
        }

        fn file(&self) -> String {
            self.0.join("iris/sandboxes.json").to_string_lossy().into_owned()
        }
    }

    #[cfg(unix)]
    impl Drop for Cfg {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_url_on_a_remote_profile_files_host_is_claimed_by_its_sandbox_and_never_dialled_plain() {
        let c = Cfg::new("claim");
        let sbx = for_url("https://remote-demo.example.test:18443/app/", None, &c.file()).unwrap().expect("the sandbox claims its own port");
        assert_eq!((sbx.name.as_str(), sbx.base.as_str(), sbx.base_host.as_str(), sbx.base_scheme.as_str()), ("p5", "remote-demo", "remote-demo.example.test", "https"));
        // the file's own origin is no sandbox's, and a port nothing claims is refused rather than dialled (the fail-closed rule, unchanged)
        assert_eq!(for_url("https://remote-demo.example.test/app/", None, &c.file()), Ok(None));
        let e = for_url("https://remote-demo.example.test:7777/", None, &c.file()).unwrap_err();
        assert!(e.0.contains("is on the remote host") && e.0.contains("no entry in") && e.0.contains("claims it"), "{}", e.0);
        // a run that resolved the sandbox answers for its own origin only
        let own = for_url("https://remote-demo.example.test:18443/x", Some(&sbx), &c.file()).unwrap();
        assert_eq!(own, Some(sbx.clone()));
        let e = for_url("https://remote-demo.example.test/app/", Some(&sbx), &c.file()).unwrap_err();
        assert!(e.0.contains("another origin of that host"), "{}", e.0);
    }

    #[cfg(unix)]
    #[test]
    fn the_origin_and_the_flags_of_a_file_based_pin_are_the_files_host_and_scheme() {
        let c = Cfg::new("flags");
        let sbx = for_url("https://remote-demo.example.test:18443/app/", None, &c.file()).unwrap().unwrap();
        assert!(require_origin(&sbx, "https://remote-demo.example.test:18443/app/").is_ok());
        for bad in ["http://remote-demo.example.test:18443/", "https://remote-demo.example.test:443/", "https://other.example:18443/"] {
            assert!(require_origin(&sbx, bad).is_err(), "{bad}");
        }
        let (args, rule) = args("https://remote-demo.example.test:18443/app/", &sbx, &[], true).unwrap();
        assert_eq!(rule, "MAP remote-demo.example.test 127.0.0.1, MAP * ~NOTFOUND");
        assert_eq!(args, vec![format!("--host-resolver-rules={rule}")]);
        let plan = plan_run("https://remote-demo.example.test:18443/app/", true, &[], false, &[], None, &c.file()).unwrap();
        assert_eq!(plan.pin.as_ref().map(|p| p.base.as_str()), Some("remote-demo"));
        assert_eq!(plan.rule.as_deref(), Some(rule.as_str()));
        // the D-14 policy is judged against the file's host too: a wildcard that covers it is refused
        assert!(super::args("https://remote-demo.example.test:18443/", &sbx, &["*.example.test".to_string()], true).is_err());
    }
}
