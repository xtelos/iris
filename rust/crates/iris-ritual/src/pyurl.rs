//! `urllib.parse.urlparse` of CPython 3.10.12, as far as the one-shot reads it: the scheme, the path with its `;params` taken off, and
//! the `hostname` and `port` of the netloc. `preflight._split` and `preflight.resolver_rule` decide which host is probed and which host the
//! resolver spares from exactly these, so a different reading is a different isolation rule (the target host spared, or not).
//!
//! The differential (`tests/differential.rs`, over `tests/data/differential.json`, written by `tests/ritual_port.py` from the real
//! `urlparse`) is the oracle. What is NOT reproduced is the NFKC check of a non-ASCII netloc (`_checknetloc`): a netloc that normalises to
//! contain `/?#@:` raises in Python and is read here as the netloc it is; no case reaches it and the Rust has no normaliser.

use iris_verdict::pystr;

/// A `ValueError` that `urlparse` or `.port` raised, with Python's message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValueError(pub String);

/// `urllib.parse.uses_params`.
const USES_PARAMS: &[&str] = &["", "ftp", "hdl", "prospero", "http", "imap", "https", "shttp", "rtsp", "rtspu", "sip", "sips", "mms", "sftp", "tel"];

/// The pieces of `urlparse(url)` the one-shot reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub scheme: String,
    pub netloc: String,
    /// The path with `;params` taken off (`ParseResult.path`).
    pub path: String,
}

fn is_scheme_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
}

/// `urlparse(url)`; `Err` where Python raises `ValueError`.
pub fn urlparse(url: &str) -> Result<Parsed, ValueError> {
    let stripped = url.trim_start_matches(|c: char| u32::from(c) <= 0x20);
    let mut rest: String = stripped.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    let mut scheme = String::new();
    if let Some(i) = rest.find(':') {
        if i > 0 && rest[..i].chars().all(is_scheme_char) {
            scheme = rest[..i].to_ascii_lowercase();
            rest = rest[i + 1..].to_string();
        }
    }
    let mut netloc = String::new();
    if rest.starts_with("//") {
        let delim = ['/', '?', '#'].iter().filter_map(|c| rest[2..].find(*c).map(|i| i + 2)).min().unwrap_or(rest.len());
        netloc = rest[2..delim].to_string();
        rest = rest[delim..].to_string();
        if (netloc.contains('[') && !netloc.contains(']')) || (netloc.contains(']') && !netloc.contains('[')) {
            return Err(ValueError("Invalid IPv6 URL".to_string()));
        }
        if netloc.contains('[') && netloc.contains(']') {
            check_bracketed_netloc(&netloc)?;
        }
    }
    if let Some(i) = rest.find('#') {
        rest.truncate(i);
    }
    if let Some(i) = rest.find('?') {
        rest.truncate(i);
    }
    let mut path = rest;
    if USES_PARAMS.contains(&scheme.as_str()) && path.contains(';') {
        // `_splitparams`: the params start at the first `;` after the last `/`
        let at = match path.rfind('/') {
            Some(slash) => path[slash..].find(';').map(|i| i + slash),
            None => path.find(';'),
        };
        if let Some(i) = at {
            path.truncate(i);
        }
    }
    Ok(Parsed { scheme, netloc, path })
}

/// `NetlocResultMixins._hostinfo`: (hostname as written, port text).
fn hostinfo(netloc: &str) -> (String, Option<String>) {
    let info = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let (hostname, port) = match info.split_once('[') {
        Some((_, bracketed)) => {
            let (host, after) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            let port = after.split_once(':').map_or("", |(_, p)| p);
            (host.to_string(), port.to_string())
        }
        None => match info.split_once(':') {
            Some((h, p)) => (h.to_string(), p.to_string()),
            None => (info.to_string(), String::new()),
        },
    };
    (hostname, if port.is_empty() { None } else { Some(port) })
}

fn check_bracketed_netloc(netloc: &str) -> Result<(), ValueError> {
    let info = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let invalid = || ValueError("Invalid IPv6 URL".to_string());
    let hostname = match info.split_once('[') {
        Some((before, bracketed)) => {
            if !before.is_empty() {
                return Err(invalid());
            }
            let (host, port) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            if !port.is_empty() && !port.starts_with(':') {
                return Err(invalid());
            }
            host
        }
        None => info.split_once(':').map_or(info, |(h, _)| h),
    };
    check_bracketed_host(hostname)
}

fn check_bracketed_host(hostname: &str) -> Result<(), ValueError> {
    if hostname.starts_with('v') {
        // `\Av[a-fA-F0-9]+\..+\Z` (the dot of `.+` is any character but a newline, and a newline cannot be here)
        let body = &hostname[1..];
        let hex = body.chars().take_while(char::is_ascii_hexdigit).count();
        let ok = hex > 0 && body[hex..].strip_prefix('.').is_some_and(|tail| !tail.is_empty());
        return if ok { Ok(()) } else { Err(ValueError("IPvFuture address is invalid".to_string())) };
    }
    let (addr, zone) = match hostname.split_once('%') {
        Some((a, z)) => (a, Some(z)),
        None => (hostname, None),
    };
    if addr.parse::<std::net::Ipv4Addr>().is_ok() && zone.is_none() {
        return Err(ValueError("An IPv4 address cannot be in brackets".to_string()));
    }
    let zone_ok = zone.is_none_or(|z| !z.is_empty() && !z.contains('%'));
    if addr.parse::<std::net::Ipv6Addr>().is_ok() && zone_ok {
        Ok(())
    } else {
        Err(ValueError(format!("{} does not appear to be an IPv4 or IPv6 address", pystr::str_repr(hostname))))
    }
}

impl Parsed {
    /// `ParseResult.hostname`: the host with its brackets and userinfo gone and its case folded (a `%zone` of an IPv6 address kept as written),
    /// or `None` when there is none.
    #[must_use]
    pub fn hostname(&self) -> Option<String> {
        let (host, _) = hostinfo(&self.netloc);
        if host.is_empty() {
            return None;
        }
        Some(match host.split_once('%') {
            Some((h, zone)) => format!("{}%{zone}", pystr::lower(h)),
            None => pystr::lower(&host),
        })
    }

    /// `ParseResult.port`: `Ok(None)` for none, else the number, or the `ValueError` Python raises (text that is not ASCII digits, or above 65535).
    pub fn port(&self) -> Result<Option<u32>, ValueError> {
        let (_, port) = hostinfo(&self.netloc);
        let Some(port) = port else { return Ok(None) };
        if !(port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty()) {
            return Err(ValueError(format!("Port could not be cast to integer value as {}", pystr::str_repr(&port))));
        }
        match port.parse::<u64>() {
            Ok(n) if n <= 65535 => Ok(Some(n as u32)),
            _ => Err(ValueError("Port out of range 0-65535".to_string())),
        }
    }

    /// `u.port or (443 if u.scheme == "https" else 80)`: port 0 is falsy in Python and reads as the scheme's default.
    pub fn port_or_default(&self) -> Result<u32, ValueError> {
        Ok(match self.port()? {
            Some(p) if p != 0 => p,
            _ => {
                if self.scheme == "https" {
                    443
                } else {
                    80
                }
            }
        })
    }
}

/// `urllib.parse.uses_relative` and `uses_netloc`, of the schemes a base that passes `waits.resolve_target` can have (`http`, `https`): both lists hold them.
const WEB_SCHEMES: &[&str] = &["http", "https"];

/// `urlparse(url, default_scheme)` as `urljoin` reads it: all six pieces. `Err` where Python raises `ValueError`.
struct Six {
    scheme: String,
    netloc: String,
    path: String,
    params: String,
    query: String,
    fragment: String,
}

fn parse_six(url: &str, default_scheme: &str) -> Result<Six, ValueError> {
    parse_pieces(url, default_scheme, true)
}

/// `urlparse` (`split_params`) or `urlsplit` (not): the same scan, and the second keeps `;params` in the path.
fn parse_pieces(url: &str, default_scheme: &str, split_params: bool) -> Result<Six, ValueError> {
    let stripped = url.trim_start_matches(|c: char| u32::from(c) <= 0x20);
    let mut rest: String = stripped.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    let mut scheme = default_scheme.trim_matches(|c: char| u32::from(c) <= 0x20).chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect::<String>();
    if let Some(i) = rest.find(':') {
        if i > 0 && rest[..i].chars().all(is_scheme_char) {
            scheme = rest[..i].to_ascii_lowercase();
            rest = rest[i + 1..].to_string();
        }
    }
    let mut netloc = String::new();
    if rest.starts_with("//") {
        let delim = ['/', '?', '#'].iter().filter_map(|c| rest[2..].find(*c).map(|i| i + 2)).min().unwrap_or(rest.len());
        netloc = rest[2..delim].to_string();
        rest = rest[delim..].to_string();
        if (netloc.contains('[') && !netloc.contains(']')) || (netloc.contains(']') && !netloc.contains('[')) {
            return Err(ValueError("Invalid IPv6 URL".to_string()));
        }
        if netloc.contains('[') && netloc.contains(']') {
            check_bracketed_netloc(&netloc)?;
        }
    }
    let mut fragment = String::new();
    if let Some((a, f)) = rest.split_once('#') {
        fragment = f.to_string();
        rest = a.to_string();
    }
    let mut query = String::new();
    if let Some((a, q)) = rest.split_once('?') {
        query = q.to_string();
        rest = a.to_string();
    }
    let mut params = String::new();
    if split_params && USES_PARAMS.contains(&scheme.as_str()) && rest.contains(';') {
        let at = match rest.rfind('/') {
            Some(slash) => rest[slash..].find(';').map(|i| i + slash),
            None => rest.find(';'),
        };
        if let Some(i) = at {
            params = rest[i + 1..].to_string();
            rest.truncate(i);
        }
    }
    Ok(Six { scheme, netloc, path: rest, params, query, fragment })
}

/// `urllib.parse.uses_netloc`.
const USES_NETLOC: &[&str] = &[
    "", "ftp", "http", "gopher", "nntp", "telnet", "imap", "wais", "file", "mms", "https", "shttp", "snews", "prospero", "rtsp", "rtspu", "rsync", "svn", "svn+ssh", "sftp", "nfs", "git", "git+ssh", "ws", "wss",
];

/// The pieces of `urlsplit(url)` (CPython 3.10.12): like [`Parsed`] with the query and the fragment, and the path whole (`;params` are not taken off).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split {
    pub scheme: String,
    pub netloc: String,
    pub path: String,
    pub query: String,
    pub fragment: String,
}

/// `urlsplit(url)`; `Err` where Python raises `ValueError`.
pub fn urlsplit(url: &str) -> Result<Split, ValueError> {
    let six = parse_pieces(url, "", false)?;
    Ok(Split { scheme: six.scheme, netloc: six.netloc, path: six.path, query: six.query, fragment: six.fragment })
}

impl Split {
    fn parsed(&self) -> Parsed {
        Parsed { scheme: self.scheme.clone(), netloc: self.netloc.clone(), path: self.path.clone() }
    }

    /// `SplitResult.hostname`.
    #[must_use]
    pub fn hostname(&self) -> Option<String> {
        self.parsed().hostname()
    }

    /// `SplitResult.port`.
    pub fn port(&self) -> Result<Option<u32>, ValueError> {
        self.parsed().port()
    }

    /// `urlunsplit((scheme, netloc, "", "", ""))`: the origin as `_join` builds it.
    #[must_use]
    pub fn origin(&self) -> String {
        let mut url = String::new();
        if !self.netloc.is_empty() || (!self.scheme.is_empty() && USES_NETLOC.contains(&self.scheme.as_str())) {
            url = format!("//{}", self.netloc);
        }
        if !self.scheme.is_empty() {
            url = format!("{}:{url}", self.scheme);
        }
        url
    }
}

/// `urlunparse` for a web scheme (a scheme in `uses_netloc`).
fn unparse(six: &Six) -> String {
    let mut url = six.path.clone();
    if !six.params.is_empty() {
        url = format!("{url};{}", six.params);
    }
    if !six.netloc.is_empty() || (!six.scheme.is_empty() && !url.starts_with("//")) {
        if !url.is_empty() && !url.starts_with('/') {
            url = format!("/{url}");
        }
        url = format!("//{}{url}", six.netloc);
    }
    if !six.scheme.is_empty() {
        url = format!("{}:{url}", six.scheme);
    }
    if !six.query.is_empty() {
        url = format!("{url}?{}", six.query);
    }
    if !six.fragment.is_empty() {
        url = format!("{url}#{}", six.fragment);
    }
    url
}

/// `urllib.parse.urljoin(base, url)` of CPython 3.10.12 for a `base` whose scheme is `http` or `https` (the only base `waits.resolve_target` joins against). `Err` where Python raises
/// `ValueError` (an IPv6 bracket that does not close in `url`).
pub fn urljoin(base: &str, url: &str) -> Result<String, ValueError> {
    if base.is_empty() {
        return Ok(url.to_string());
    }
    if url.is_empty() {
        return Ok(base.to_string());
    }
    let b = parse_six(base, "")?;
    let u = parse_six(url, &b.scheme)?;
    // a base that is not a web url never reaches here (`waits.resolve_target` returns the url as written), so the only scheme `uses_relative` and `uses_netloc` both hold is the base's own
    if u.scheme != b.scheme || !WEB_SCHEMES.contains(&u.scheme.as_str()) {
        return Ok(url.to_string());
    }
    let mut out = Six { scheme: u.scheme.clone(), netloc: u.netloc.clone(), path: u.path.clone(), params: u.params.clone(), query: u.query.clone(), fragment: u.fragment.clone() };
    if !u.netloc.is_empty() {
        return Ok(unparse(&out));
    }
    out.netloc = b.netloc.clone();
    if u.path.is_empty() && u.params.is_empty() {
        out.path = b.path.clone();
        out.params = b.params.clone();
        if u.query.is_empty() {
            out.query = b.query.clone();
        }
        return Ok(unparse(&out));
    }
    let mut base_parts: Vec<&str> = b.path.split('/').collect();
    if base_parts.last().is_some_and(|l| !l.is_empty()) {
        base_parts.pop();
    }
    let segments: Vec<String> = if u.path.starts_with('/') {
        u.path.split('/').map(str::to_string).collect()
    } else {
        let mut all: Vec<String> = base_parts.iter().map(|s| (*s).to_string()).chain(u.path.split('/').map(str::to_string)).collect();
        if all.len() > 2 {
            let last = all.len() - 1;
            let middle: Vec<String> = all[1..last].iter().filter(|s| !s.is_empty()).cloned().collect();
            let mut joined = vec![all[0].clone()];
            joined.extend(middle);
            joined.push(all[last].clone());
            all = joined;
        }
        all
    };
    let mut resolved: Vec<&str> = Vec::new();
    for seg in &segments {
        match seg.as_str() {
            ".." => {
                resolved.pop();
            }
            "." => {}
            other => resolved.push(other),
        }
    }
    if segments.last().is_some_and(|l| l == "." || l == "..") {
        resolved.push("");
    }
    let joined = resolved.join("/");
    out.path = if joined.is_empty() { "/".to_string() } else { joined };
    Ok(unparse(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pieces_of_a_plain_url() {
        let p = urlparse("http://User:pw@Example.COM:8080/a/b;c?d=1#e").unwrap();
        assert_eq!((p.scheme.as_str(), p.netloc.as_str(), p.path.as_str()), ("http", "User:pw@Example.COM:8080", "/a/b"));
        assert_eq!(p.hostname().as_deref(), Some("example.com"));
        assert_eq!(p.port(), Ok(Some(8080)));
    }

    #[test]
    fn port_zero_reads_as_the_default_and_a_bad_port_is_a_value_error() {
        assert_eq!(urlparse("http://h:0/").unwrap().port_or_default(), Ok(80));
        assert_eq!(urlparse("https://h/").unwrap().port_or_default(), Ok(443));
        assert!(urlparse("http://h:99999/").unwrap().port().is_err());
        assert!(urlparse("http://h:x/").unwrap().port().is_err());
        assert_eq!(urlparse("http://[::1/").unwrap_err(), ValueError("Invalid IPv6 URL".to_string()));
    }

    #[test]
    fn a_data_url_has_no_netloc() {
        let p = urlparse("data:text/html,<h1>x</h1>").unwrap();
        assert_eq!((p.scheme.as_str(), p.hostname()), ("data", None));
    }

    #[test]
    fn urlsplit_keeps_the_params_in_the_path_where_urlparse_splits_them_off() {
        let p = urlsplit("http://User:pw@Example.COM:8080/a/b;c?d=1#e").unwrap();
        assert_eq!((p.scheme.as_str(), p.netloc.as_str(), p.path.as_str(), p.query.as_str(), p.fragment.as_str()), ("http", "User:pw@Example.COM:8080", "/a/b;c", "d=1", "e"));
        assert_eq!(p.hostname().as_deref(), Some("example.com"));
        assert_eq!(p.port(), Ok(Some(8080)));
        // the origin `learn._join` rebuilds routes on: scheme and netloc only, whatever else the start url carried
        assert_eq!(p.origin(), "http://User:pw@Example.COM:8080");
        assert_eq!(urlsplit("http://h:1/x?y#z").unwrap().origin(), "http://h:1");
        assert_eq!(urlsplit("http://h").unwrap().origin(), "http://h");
    }

    #[test]
    fn urlsplit_raises_where_the_python_does_and_a_bad_port_is_a_port_error() {
        assert!(urlsplit("http://[::1/").is_err());
        assert!(urlsplit("http://[::1]:9/").is_ok());
        let bad = urlsplit("http://h:99999/").unwrap();
        assert!(bad.port().is_err());
        assert_eq!(urlsplit("http://h:0/").unwrap().port(), Ok(Some(0)));
        assert_eq!(urlsplit("http://h/").unwrap().port(), Ok(None));
    }
}
