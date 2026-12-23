//! D-14 (2026-12-04, mechanism of 2026-12-05, leaf check of 2026-12-07): WHAT A PINNED SANDBOX RUN MAY REACH, decided before anything is dialled, and WHICH CERTIFICATE
//! THE DOCUMENT CAME UNDER, checked as it commits, in the Rust only (the frozen Python keeps its gaps until P8-56).
//!
//! A pin is checked by Chrome itself: [`crate::sandbox_trust`] gives the browser a private certificate store that trusts the pinned certificate, so every
//! connection, the document's and every later one, must chain to a trusted certificate and name the host. **That store ADDS the pin and does not take the browser's
//! public roots away** (Chrome keeps its compiled-in Chrome Root Store, and Linux has no switch that turns it off), so a connection to the remote host's name under a
//! publicly trusted certificate for that name is accepted too, and a relay that sends Chrome's connections to the real remote host (which carries one) would be
//! judged as the sandbox. The store alone does not close that, and [`Check`] does for the document: as a navigation commits, before anything of the page is read,
//! the certificate Chrome used for the document must be the pin (its key is the pin) or one the pinned certificate's key signed, else the run is
//! `refused:sandbox` and nothing is judged. What it does NOT see is stated in `docs/gotchas/profiles-learn-states.md` and the SPEC's D-14 row: a LATER connection
//! to the same origin (a script, an image, a `fetch`) under a public certificate is not read, because Chrome reports no per-connection certificate.
//! (The first build of D-14 read the leaf over CDP behind a `Fetch` hold and was removed for the trust store; the history is in the gotcha.)
//!
//! What else stays here is the reach the pin may not widen, because the pinned certificate is trusted by the browser for EVERY host name and not only the sandbox's:
//! a pinned run refuses `--allow-all-hosts` (the page could then reach hosts that the pin would vouch for) and EVERY `--allow-host` but the remote host's own name,
//! and an entry that covers the remote host is also the resolver bug that sends it to real DNS (review P8-32 finding 4: Chrome applies an `EXCLUDE` before any
//! `MAP`). All are `refused:sandbox` with the nothing-dialled payload `cli.sandbox_refusal` prints, and `sandbox::args` refuses them too, so the flags are never built.

use std::path::Path;

use iris_cdp::{codec, Browser, CdpError, Deadline, LaunchOptions, Navigated, Page};
use iris_verdict::Value;
use iris_script::sandboxes::{self, Sandbox};

use crate::sandbox::host_key;
use crate::tls::verify::signed_by;
use crate::tls::x509::Cert;
use crate::visual::{b64_decode, b64_encode};

/// Does the allow entry `entry` (a host or `*.suffix`, already validated) EXCLUDE `host` from the blackhole? A wildcard covers every name that ends in its
/// suffix after a dot, at any depth (Chrome's `*` is a glob); a name entry covers only itself, and the pinned host's own name is deduplicated before the rule is
/// built, so it is harmless and never reaches here as a cover.
#[must_use]
pub fn covers(entry: &str, host: &str) -> bool {
    let (entry, host) = (host_key(entry), host_key(host));
    match entry.strip_prefix("*.") {
        Some(suffix) => !suffix.is_empty() && host.len() > suffix.len() && host.ends_with(suffix) && host[..host.len() - suffix.len()].ends_with('.'),
        None => false,
    }
}

/// The refusal sentence of a pinned run that widens the browser's reach, or `None` when the run is allowed to proceed (D-14). The host is the one the sandbox's
/// base profile serves, `blackhole` false is `--allow-all-hosts`, and `allow_hosts` is the run's effective allow-list.
#[must_use]
pub fn policy(sbx: &Sandbox, blackhole: bool, allow_hosts: &[String]) -> Option<String> {
    let host = sbx.base_host.as_str();
    let who = sandboxes::quoted(&format!("{}@{}", sbx.base, sbx.name), 40);
    if !blackhole {
        return Some(format!(
            "{who} is pinned to one certificate, which the browser trusts for every host name, and --allow-all-hosts would let that pin vouch for every host the page reaches; a sandbox run keeps the blackhole on, so it is refused and nothing was dialled"
        ));
    }
    if let Some(first) = allow_hosts.iter().find(|e| covers(e, host)) {
        return Some(format!(
            "{who} serves {} and the allow-host entry {} covers that name, which sends it to real DNS instead of the sandbox (the resolver applies an exclusion before the mapping); a sandbox run refuses an allow-host that covers its own host, and nothing was dialled",
            sandboxes::quoted(host, 60),
            sandboxes::quoted(first, 60)
        ));
    }
    // the pinned certificate is trusted by the browser for every host name, so an allowed host would be vouched for by it. The remote host's own name is deduplicated
    // before the rule is built and adds nothing.
    if let Some(first) = allow_hosts.iter().find(|e| host_key(e) != host_key(host)) {
        return Some(format!(
            "{who} is pinned to one certificate that the browser trusts for every host name, so the allow-host entry {} would let that pin vouch for another host's connections too; a sandbox run takes no allow-host but its own host's name, and nothing was dialled",
            sandboxes::quoted(first, 60)
        ));
    }
    None
}

/// **THE ONE STEP EVERY LAUNCH FOR A SANDBOX TAKES** (security audit F1 of P8-39): the private certificate store ([`crate::sandbox_trust::prepare`], which sets the browser's `HOME` and
/// its XDG directories on `opts.env`) and the leaf check of the run ([`Check`]), or nothing at all for a run that pins no sandbox.
///
/// `pin` is what the run's [`crate::plan::Plan`] says (`Plan::pin`, set by `sandbox::plan_run` together with the resolver rule), so a door that takes the rule from the plan takes the
/// pin from the same place. Every launch in this crate that can reach a sandbox calls this between making its profile directory and spawning the browser, and every navigation to
/// the sandbox's origin then goes through the returned [`Check`] (`Check::navigate`). `tests/sandbox_pin_launches.rs` fails when a launch of a browser is added that does not.
///
/// # Errors
/// The sentence of a `refused:sandbox` answer: the store could not be built, or a certificate of it could not be read again. The caller launches nothing and returns it as that state.
pub fn arm(profile: &Path, pin: Option<&Sandbox>, opts: &mut LaunchOptions) -> Result<Option<Check>, String> {
    let Some(sbx) = pin else { return Ok(None) };
    let trust = crate::sandbox_trust::prepare(profile, sbx, &|k| std::env::var(k).ok())?;
    // the store ADDS the pin and Chrome keeps its public roots, so the document's certificate is read as it commits
    let check = Check::new(sbx, &trust.anchors)?;
    opts.env = trust.env;
    Ok(Some(check))
}

/// The base64 DER certificates the browser's table holds for `origin` (`Network.getCertificate`, the chain the server sent, the leaf first).
///
/// **The read is by ORIGIN**: Chrome keeps one table per origin and answers from ONE of the same-origin resources the session has seen (measured, in no order a
/// caller can use). A navigation's commit empties it, and `Page.navigate` answers on commit, so a read made as that answer arrives holds the document's own
/// resource and, at most, what the page asked for in the few milliseconds since: that is why [`Check`] reads it there and nowhere later.
fn certificate_chain(b: &Browser, session: &str, origin: &str) -> Result<Vec<String>, CdpError> {
    let got = b.call(Some(session), "Network.getCertificate", codec::dict(vec![("origin", Value::Str(origin.to_string()))]), Deadline::after(std::time::Duration::from_secs(10)))?;
    match got.get("tableNames") {
        Some(Value::List(items)) => Ok(items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()),
        _ => Err(CdpError::Unreadable { method: "Network.getCertificate".to_string(), why: "the browser returned no certificate list".to_string() }),
    }
}

/// The origin of a document url as `(scheme, host, port)`, the port normalised against the scheme, host without the dot or brackets. `None` for a url with no host.
fn origin_of(url: &str) -> Option<(String, String, i64)> {
    let (scheme, host, port) = crate::netwatch::origin_of(url);
    let (scheme, host) = (scheme?, host?);
    let port = port?.parse::<i64>().ok()?;
    Some((scheme, host_key(&host), port))
}

/// The leaf check of one pinned run (module docs): built from the sandbox and the certificates the run's private store trusts ([`crate::sandbox_trust::Trust::anchors`]),
/// asked at every navigation to a document ([`Check::navigate`]).
pub struct Check {
    who: String,
    tuple: (String, String, i64),
    origin: String,
    spki: String,
    anchors: Vec<Cert>,
}

impl Check {
    /// # Errors
    /// A sentence when a certificate the store trusts cannot be parsed again (the run is then not made).
    pub fn new(sbx: &Sandbox, anchors: &[Vec<u8>]) -> Result<Check, String> {
        let who = sandboxes::quoted(&format!("{}@{}", sbx.base, sbx.name), 40);
        let (scheme, host) = (sbx.base_scheme.clone(), host_key(&sbx.base_host));
        let origin = format!("{scheme}://{host}:{}", sbx.port);
        let anchors = anchors.iter().map(|der| Cert::parse(der).ok_or_else(|| format!("{who}: a certificate of the private store could not be read again"))).collect::<Result<Vec<_>, _>>()?;
        Ok(Check { who, tuple: (scheme, host, sbx.port), origin, spki: sbx.spki.clone(), anchors })
    }

    /// Is `leaf` the pin's certificate: its key is the pin, or a certificate of the store signed it (the other shape a sandbox has: the pin is a CA's key and the
    /// server sends the leaf it signed)? The anchors are the certificates of `ca_file` whose key is the pin, so a leaf a public root signed is neither.
    fn is_pinned(&self, leaf: &Cert) -> bool {
        b64_encode(ring::digest::digest(&ring::digest::SHA256, &leaf.spki_der).as_ref()) == self.spki || self.anchors.iter().any(|a| signed_by(leaf, a))
    }

    /// The sentence that refuses a document, or `None` when the certificate the browser used for it is the pin's. `chain` is what the browser reported.
    fn judge(&self, url: &str, chain: &Result<Vec<String>, CdpError>) -> Option<String> {
        let unread = |why: &str| Some(format!("{}: {why}, so the page is not judged", self.who));
        // ANY error of the read is a refusal and the kind of it stays typed until here: an unread certificate is never a pass
        let chain = match chain {
            Ok(c) => c,
            Err(e) => return unread(&format!("the browser would not say which certificate it used ({e})")),
        };
        let Some(first) = chain.first() else { return unread("the browser reported no certificate for the document") };
        let Some(leaf) = b64_decode(first).filter(|d| !d.is_empty()).and_then(|d| Cert::parse(&d)) else { return unread("the browser's certificate for the document could not be read") };
        if self.is_pinned(&leaf) {
            return None;
        }
        let got = b64_encode(ring::digest::digest(&ring::digest::SHA256, &leaf.spki_der).as_ref());
        Some(format!(
            "{} is pinned to the key {} and the certificate the browser used for {} has the key {}, which the pinned certificate did not sign: the browser also trusts its own public roots, so a page served under another certificate is not the sandbox's and is not judged",
            self.who,
            sandboxes::quoted(&self.spki, 60),
            sandboxes::quoted(url, 120),
            sandboxes::quoted(&got, 60)
        ))
    }

    /// The Network domain on, which the certificate read needs: `Network.getCertificate` answers an empty table for a page whose agent is not enabled (measured: every
    /// document of a session opened without it was "no certificate reported"). A verify arms it with its watch before the first load; a session or a one-shot session that has no watch
    /// of its own calls this before its first navigation. Enabling an enabled domain changes nothing.
    ///
    /// # Errors
    /// The browser's own error (the pinned run is then not made).
    pub fn arm_network(&self, b: &Browser, page: &Page) -> Result<(), CdpError> {
        b.call(Some(&page.session), "Network.enable", codec::dict(vec![]), Deadline::after(std::time::Duration::from_secs(10))).map(|_| ())
    }

    /// `Page.navigate` to `url`, with the document's certificate read the moment it commits. Returns the navigation's own answer and, when the document was served
    /// under a certificate that is not the pin's (or the browser would not say which), the sentence of the refusal: that navigation then waits for nothing more.
    ///
    /// A navigation to another origin (the `about:blank` of a bounce) and one that committed Chrome's own error document (a refused connection: there is no
    /// connection to read, and the arms judge the error) are not read. A load AFTER a refused one is read on its own.
    pub fn navigate(&self, b: &Browser, page: &Page, url: &str, deadline: Deadline) -> (Result<Navigated, CdpError>, Option<String>) {
        self.navigate_observed(b, page, url, deadline, &mut || {})
    }

    /// [`Check::navigate`] with `before_read` run once, between the commit and the certificate read, for a document that is read: the one seam a test has to put the browser's
    /// state (a dialog the page raised) in place BEFORE the read, which is the order the race of 2026-12-09 needed and a real page reaches only by timing. The shipped path passes a no-op.
    #[doc(hidden)]
    pub fn navigate_observed(&self, b: &Browser, page: &Page, url: &str, deadline: Deadline, before_read: &mut dyn FnMut()) -> (Result<Navigated, CdpError>, Option<String>) {
        let mut refusal: Option<String> = None;
        let here = origin_of(url).as_ref() == Some(&self.tuple);
        if here {
            // THE CERTIFICATE READ NEEDS THE NETWORK DOMAIN ON WHEN THE DOCUMENT COMMITS, whatever has happened to it since the run armed it (P8-39 review, finding 2: a wait that
            // gave the domain back made every later document "no certificate reported", a refusal of the TRUE server). Enabling an enabled domain changes nothing, and a domain that
            // cannot be enabled is the navigation's failure, never a page that is judged unread.
            if let Err(e) = self.arm_network(b, page) {
                return (Err(e), None);
            }
        }
        let answer = b.navigate_with(page, url, deadline, &mut |nav| {
            if !here || nav.error_text.is_some() || nav.loader_id.is_none() {
                return Ok(());
            }
            before_read();
            match self.judge(url, &certificate_chain(b, &page.session, &self.origin)) {
                None => Ok(()),
                Some(why) => {
                    refusal = Some(why.clone());
                    Err(CdpError::Refused(why))
                }
            }
        });
        (answer, refusal)
    }

    /// The refusal sentence of a document the check could not read: the same words [`Check::judge`] uses for an unread certificate.
    fn unread(&self, why: &str) -> String {
        format!("{}: {why}, so the page is not judged", self.who)
    }

    /// The refusal sentence of a document that committed as Chrome's own ERROR page (`errorText` set: a certificate it refused, a connection reset). [`Check::navigate`] leaves such a commit to the
    /// arms of a verdict, which read `chrome-error://` as `unverified:elsewhere`; a door with no arms (`iris learn` films and measures) has nothing to judge it, so it refuses it here: an error page is
    /// not the sandbox's page, and a film of it must never be a measurement of the app.
    #[must_use]
    pub fn error_document(&self, url: &str, error_text: &str) -> String {
        self.unread(&format!("the browser could not load {} ({}), so what it shows is its own error page and not the sandbox's", sandboxes::quoted(url, 120), sandboxes::quoted(error_text, 80)))
    }

    /// **`Page.navigate` sent from INSIDE a film** (`iris learn`'s samples), with the document's certificate read the moment it commits: the film starts first and the load happens under
    /// its camera, so this does not wait for the document to complete ([`Browser::begin_navigation_with`]) and the wait for the COMMIT is all it holds the film back for. `Ok` is the commit
    /// the browser answered (`None` for a navigation to another origin, which is not read), and its `error_text` is set for Chrome's own error document, which has no connection to read: the
    /// caller decides what an error document is (a film has no arm to judge it, so `learn` refuses it for a sandbox).
    ///
    /// **`Err` is ALWAYS a refusal sentence, never a browser failure:** the navigation may already be on its way, and a caller that read the page after an answer it could not judge would be reading a
    /// document nothing has checked (an unread certificate is never a pass). The sentence is the leaf check's own for a certificate that is not the pin's, and "would not say" for every
    /// failure of the read or of the wait for the commit.
    ///
    /// # Errors
    /// The refusal sentence.
    pub fn begin_navigation(&self, b: &Browser, page: &Page, url: &str, wait: Deadline) -> Result<Option<Navigated>, String> {
        self.begin_navigation_observed(b, page, url, wait, &mut || {})
    }

    /// [`Check::begin_navigation`] with `before_read` run once between the commit and the certificate read (the seam [`Check::navigate_observed`] gives a test).
    ///
    /// # Errors
    /// The refusal sentence.
    #[doc(hidden)]
    pub fn begin_navigation_observed(&self, b: &Browser, page: &Page, url: &str, wait: Deadline, before_read: &mut dyn FnMut()) -> Result<Option<Navigated>, String> {
        let here = origin_of(url).as_ref() == Some(&self.tuple);
        if !here {
            return b.begin_navigation(page, url).map(|()| None).map_err(|e| self.unread(&format!("the navigation to {} could not be sent ({e})", sandboxes::quoted(url, 120))));
        }
        if let Err(e) = self.arm_network(b, page) {
            return Err(self.unread(&format!("the browser would not turn the network domain on ({e})")));
        }
        let mut seen: Option<Navigated> = None;
        let mut refusal: Option<String> = None;
        let sent = b.begin_navigation_with(page, url, wait, &mut |nav| {
            seen = Some(nav.clone());
            if nav.error_text.is_some() || nav.loader_id.is_none() {
                return Ok(());
            }
            before_read();
            match self.judge(url, &certificate_chain(b, &page.session, &self.origin)) {
                None => Ok(()),
                Some(why) => {
                    refusal = Some(why.clone());
                    Err(CdpError::Refused(why))
                }
            }
        });
        if let Some(why) = refusal {
            return Err(why);
        }
        match sent {
            Ok(()) => Ok(seen),
            Err(e) => Err(self.unread(&format!("the browser would not say that the navigation to {} committed ({e})", sandboxes::quoted(url, 120)))),
        }
    }

    /// The tab's top document as `(loader id, url)` (`Page.getFrameTree`). `Err` is a refusal sentence: a browser that will not say which document it is showing leaves the page unjudged.
    ///
    /// # Errors
    /// The refusal sentence.
    pub fn document(&self, b: &Browser, page: &Page) -> Result<(String, String), String> {
        let got = b.call(Some(&page.session), "Page.getFrameTree", codec::dict(vec![]), Deadline::after(std::time::Duration::from_secs(10)));
        let v = got.map_err(|e| self.unread(&format!("the browser would not say which document it is showing ({e})")))?;
        let frame = v.get("frameTree").and_then(|t| t.get("frame"));
        let text = |k: &str| frame.and_then(|f| f.get(k)).and_then(Value::as_str).map(str::to_string);
        match (text("loaderId"), text("url")) {
            (Some(loader), Some(url)) => Ok((loader, url)),
            _ => Err(self.unread("the browser would not say which document it is showing")),
        }
    }

    /// Is the tab still on the document whose certificate was read (`loader_id`, from [`Check::navigate`] or [`Check::begin_navigation`])? A page script can load another document of the
    /// sandbox's origin while a film runs, and the read was made at the commit of the first: that document's certificate was never read. The tab's own top frame says which loader it is
    /// on ([`Check::document`]), and a different one, or an answer that cannot be read, is a refusal (the same sentence shape as an unread certificate).
    ///
    /// # Errors
    /// The refusal sentence.
    pub fn still_on(&self, b: &Browser, page: &Page, loader_id: &str) -> Result<(), String> {
        if self.document(b, page)?.0 == loader_id {
            Ok(())
        } else {
            Err(self.unread("a script loaded another document after the one whose certificate was read, and that document's certificate was never read"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: &str = "remote-demo-dev.example-domains.test";

    /// The read's error stays typed up to the judge, and EVERY kind of it is a refusal: an unread certificate can never be a pass.
    #[test]
    fn an_unread_certificate_is_a_refusal_whatever_the_error() {
        let sbx = Sandbox { name: "p5".into(), base: "app".into(), base_host: "remote-demo-dev.example-domains.test".into(), base_scheme: "https".into(), port: 9443, connect: "127.0.0.1".into(), ca_file: "/x/ca.pem".into(), spki: "A".repeat(43) + "=" };
        let check = Check::new(&sbx, &[]).unwrap();
        let url = format!("https://{DEV}:9443/p.html");
        let errors = [
            CdpError::DialogOpen { kind: "confirm".into(), message: "Use x".into() },
            CdpError::Timeout { what: "Network.getCertificate (id=1)".into(), waited: std::time::Duration::from_secs(10), malformed: 0, missed: 0 },
            CdpError::Closed("gone".into()),
            CdpError::Remote { method: "Network.getCertificate".into(), code: -32000, message: "no".into() },
            CdpError::Unreadable { method: "Network.getCertificate".into(), why: "the browser returned no certificate list".into() },
        ];
        for e in errors {
            let why = check.judge(&url, &Err(e.clone())).unwrap_or_else(|| panic!("{e:?} was judged a pass"));
            assert!(why.contains("would not say which certificate it used") && why.contains(&e.to_string()) && why.ends_with("so the page is not judged"), "{why}");
        }
        assert!(check.judge(&url, &Ok(vec![])).is_some(), "an empty table is a refusal too");
    }

    #[test]
    fn a_certificate_is_signed_by_its_own_key_and_not_by_another_certificates() {
        use crate::tls::x509::pem_certs;
        let a = pem_certs(include_str!("../tests/data/sandbox_trust_a.pem")).unwrap().remove(0);
        let b = pem_certs(include_str!("../tests/data/sandbox_trust_b.pem")).unwrap().remove(0);
        assert!(signed_by(&a, &a) && signed_by(&b, &b), "a self-signed certificate is signed by its own key (the pin is the leaf itself)");
        assert!(!signed_by(&a, &b) && !signed_by(&b, &a), "another certificate's key did not sign it");
    }

    #[test]
    fn a_wildcard_covers_every_name_below_its_suffix_and_nothing_else() {
        for e in ["*.example-domains.test", "*.EXAMPLE-DOMAINS.TEST", "*.example-domains.test.", "*.test"] {
            assert!(covers(e, DEV), "{e}");
        }
        for e in ["*.deep.remote-demo-dev.example-domains.test", "*.cdn.example", "example-domains.test", DEV, "*.", "*", "*.remote-demo-dev.example-domains.test"] {
            assert!(!covers(e, DEV), "{e}");
        }
        // the apex of a wildcard is not below it, and a longer name that merely ends in the same letters is not a label boundary
        assert!(!covers("*.example.com", "example.com"));
        assert!(!covers("*.xample.com", "example.com"));
        assert!(covers("*.com", "example.com"));
    }

    #[test]
    fn a_pinned_run_that_widens_its_reach_is_refused_and_one_that_does_not_is_not() {
        let sbx = Sandbox { name: "p5".into(), base: "app".into(), base_host: "remote-demo-dev.example-domains.test".into(), base_scheme: "https".into(), port: 9443, connect: "127.0.0.1".into(), ca_file: "/x/ca.pem".into(), spki: "A".repeat(43) + "=" };
        assert!(policy(&sbx, true, &[]).is_none());
        assert!(policy(&sbx, true, &[DEV.to_string(), DEV.to_uppercase()]).is_none(), "the host's own name is deduplicated and adds no reach");
        for far in ["*.cdn.example", "cdn.example", "fonts.example.com"] {
            assert!(policy(&sbx, true, &[far.to_string()]).is_some_and(|w| w.contains("would let that pin vouch for another host's connections") && w.contains(far)), "{far}: the pin is browser-wide, so any other allowed host rides on it");
        }
        assert!(policy(&sbx, false, &[]).is_some_and(|w| w.contains("--allow-all-hosts")), "--allow-all-hosts, whatever the list");
        assert!(policy(&sbx, true, &["*.cdn.example".to_string(), "*.example-domains.test".to_string()]).is_some_and(|w| w.contains("covers that name") && w.contains("*.example-domains.test")));
    }
}
