//! The preflight's status against Chrome's own record (P8-30), ported from `ritual_verify.chrome_served_the_document`, `_same_document`,
//! `_document_host` and the two rewrites of `preflight` in `_verify`.
//!
//! `preflight.check` is a bare GET carrying no User-Agent and no browser headers. The document iris photographs and judges is the one CHROME
//! fetched, a structurally different request, and a bot filter can answer one 403 and the other the real page. So when the probe said 4xx and
//! Chrome's own network record shows the document was served, the status claim is WITHDRAWN (said out loud in the reason); when Chrome's record
//! is blind (events lost) the claim is UNWITNESSED: not made, not withdrawn, and the run cannot pass (`unverified:network`). Otherwise the status
//! stands and `fail:status` outranks every arm that reads the page.
//!
//! What makes withdrawal safe is `judge`, not the guards here: a document Chrome was REFUSED always lands in the network arm's `failures`, which
//! is `fail:network` whatever the preflight says. The two guards buy an accurate reason, and `excused` is the half that prevents a pass.

use iris_verdict::pystr;
use iris_verdict::text;

use crate::netwatch::{self, Network};

/// `_document_host`: the host of a url normalised for a same-document compare (lowercase, a trailing dot dropped). `None` if absent.
///
/// DIFFERENCE FROM THE PYTHON, in the safe direction: the Python converts an IDN host to punycode (`host.encode("idna")`) so a target written
/// `пример.рф` meets Chrome's `xn--...` record. There is no IDNA table here (a dependency this crate does not take), so a host with a non-ASCII
/// character is returned as written and [`same_document`] answers `true` for it: over-matching suppresses a withdrawal (the status stays
/// `fail:status`), which is the direction the Python's own docstring calls safe.
fn document_host(url: &str) -> Option<String> {
    let host = netwatch::origin_of(url).1?;
    let host = host.trim_end_matches('.').to_string();
    if host.is_empty() {
        return None;
    }
    Some(if host.is_ascii() { host.to_ascii_lowercase() } else { host })
}

/// `_same_document`: are these two urls the same document, compared as (host, path)? NOT the scheme and NOT the port (a target `http://host/` whose
/// server answers on `https://` is ordinary, and a request on another port of the same host reads as "might be the document", which SUPPRESSES a
/// withdrawal). The path is compared raw and percent-decoded; every normalisation over-matches on purpose.
#[must_use]
pub fn same_document(a: &str, b: Option<&str>) -> bool {
    let Some(b) = b else { return false };
    let (Some(a_host), Some(b_host)) = (document_host(a), document_host(b)) else { return false };
    if !a_host.is_ascii() || !b_host.is_ascii() {
        return true;
    }
    if a_host != b_host {
        return false;
    }
    let (Some(a_path), Some(b_path)) = (netwatch::path_of(a), netwatch::path_of(b)) else { return false };
    a_path == b_path || pystr::unquote(&a_path) == pystr::unquote(&b_path)
}

/// `chrome_served_the_document`: does Chrome's own network record contradict a header-less probe's refusal? True only when the counts are there,
/// at least one in-scope request was counted that was neither a failure nor excused, no failed (or excused) request IS the target document, and the
/// reading is not blind (not `unverified:network`, no dropped events).
#[must_use]
pub fn chrome_served_the_document(url: &str, net: &Network) -> bool {
    if net.state == "unverified:network" || net.dropped != 0 {
        return false;
    }
    let failed = i64::try_from(net.failures.len()).unwrap_or(i64::MAX);
    let excused = i64::try_from(net.excused.len()).unwrap_or(i64::MAX);
    if net.counted - failed - excused <= 0 {
        return false;
    }
    // BOTH SIDES IN THE SAME SPELLING, AND NEITHER CUT: the failure keeps its url whole and escaped, and only the result handed back is cut
    let mine = text::printable(url, None);
    !net.failures.iter().chain(net.excused.iter()).any(|row| same_document(mine.as_str(), row.url.as_deref()))
}

/// What the probe's 4xx or 5xx becomes once Chrome's record is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    /// No claim to make or to take back: the probe answered under 400 (or nothing), or the status stands as `fail:status`.
    Stands,
    /// The probe's status is withdrawn: Chrome was served this document.
    Withdrawn(i64),
    /// The probe's status is not claimed and not withdrawn: Chrome's record is blind.
    Unwitnessed(i64),
}

/// The rewrite of the preflight `_verify` makes after the capture: `(standing, the new reason of the preflight, when it changed)`.
#[must_use]
pub fn withdraw(url: &str, status: Option<u16>, net: Option<&Network>) -> (Standing, Option<String>) {
    let Some(st) = status.filter(|s| *s >= 400).map(i64::from) else { return (Standing::Stands, None) };
    if let Some(n) = net {
        if chrome_served_the_document(url, n) {
            let said = format!(
                "the header-less probe answered {st}, which is what a bot filter commonly answers a request carrying no browser headers; Chrome's own requests for this document were served ({} in-scope, {} failed, none of them this document), so iris withdraws that status claim rather than making a wrong one",
                n.counted,
                n.failures.len()
            );
            return (Standing::Withdrawn(st), Some(said));
        }
        if n.state == "unverified:network" || n.dropped != 0 {
            let said = format!("the header-less probe answered {st} and iris could not witness whether Chrome was served this document, because its own event record is incomplete");
            return (Standing::Unwitnessed(st), Some(said));
        }
    }
    (Standing::Stands, None)
}

/// The clause a withdrawal appends to the reason of EVERY verdict (the fact is true of the run rather than of the arm).
#[must_use]
pub fn withdrawn_clause(reason: &str, status: i64) -> String {
    format!("{reason} (iris withdrew the header-less probe's {status}: Chrome was served this document, so NO status was judged and a block or challenge page under 400 reads the same here; read the capture)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netwatch::Row;

    fn net(counted: i64, failures: &[&str], excused: &[&str]) -> Network {
        let row = |u: &&str| Row { url: Some((*u).to_string()), status: Some(Some(403)), reason: String::new() };
        Network {
            state: if failures.is_empty() { "network-clean" } else { "fail:network" }.to_string(),
            reason: String::new(),
            policy: None,
            origin: None,
            failures: failures.iter().map(row).collect(),
            counted,
            total: counted,
            dropped: 0,
            excused: excused.iter().map(row).collect(),
            blocked: Vec::new(),
            navigated_away: Vec::new(),
        }
    }

    #[test]
    fn a_refused_document_is_never_withdrawn() {
        assert!(!chrome_served_the_document("http://h/", &net(1, &["http://h/"], &[])), "everything counted failed: not a witness");
        assert!(!chrome_served_the_document("http://h/p", &net(3, &["http://h/p"], &[])), "the refused request IS the document");
        assert!(chrome_served_the_document("http://h/p", &net(3, &["http://h/other.css"], &[])));
        assert!(!chrome_served_the_document("http://h/", &net(1, &[], &["http://h/"])), "an excused document is not served: it was allowed to be lost");
    }

    #[test]
    fn a_blind_record_is_unwitnessed_not_withdrawn() {
        let mut n = net(5, &[], &[]);
        n.dropped = 2;
        assert_eq!(withdraw("http://h/", Some(403), Some(&n)).0, Standing::Unwitnessed(403));
        n.dropped = 0;
        n.state = "unverified:network".to_string();
        assert_eq!(withdraw("http://h/", Some(403), Some(&n)).0, Standing::Unwitnessed(403));
        assert_eq!(withdraw("http://h/", Some(403), Some(&net(5, &[], &[]))).0, Standing::Withdrawn(403));
        assert_eq!(withdraw("http://h/", Some(403), Some(&net(1, &["http://h/"], &[]))).0, Standing::Stands);
        assert_eq!(withdraw("http://h/", Some(200), Some(&net(5, &[], &[]))).0, Standing::Stands);
        assert_eq!(withdraw("http://h/", None, None).0, Standing::Stands);
    }

    #[test]
    fn two_spellings_of_one_document_are_one_document() {
        assert!(same_document("http://h/p", Some("https://h:443/p?q=1#f")), "scheme, port, query and fragment do not make another document");
        assert!(same_document("http://H./caf%C3%A9", Some("http://h/caf\u{e9}")), "case, a trailing dot and a percent-decoded path");
        assert!(!same_document("http://h/a", Some("http://h/b")));
        assert!(!same_document("http://h/a", Some("http://other/a")));
        assert!(!same_document("http://h/a", None));
        assert!(same_document("http://h/a", Some("http://\u{43f}\u{440}\u{438}\u{43c}\u{435}\u{440}.\u{440}\u{444}/b")), "an IDN host over-matches, the safe direction");
    }
}
