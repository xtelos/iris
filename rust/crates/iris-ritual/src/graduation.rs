//! The graduation rule (TR-08, `iris/graduation.py`, P8-29): a check may BLOCK only after it has passed 20 unseen pages.
//!
//! A `fail:` from a page-reading check is a positive claim about somebody's app. The planted proof (`checks.rs`) shows a check can see the
//! defect it was built around; it says nothing about whether the check stays quiet on pages nobody tuned it on. So a check earns the right
//! to refuse a verdict from pages it was not built around, and until it has its finding is ADVISORY: said out loud, never dropped, and moving
//! no verdict. Three states: `graduated` (the ledger holds a clean streak of [`THRESHOLD`] distinct unseen pages), `grandfathered` (the check
//! was already refusing verdicts when the rule landed: the five names of [`GRANDFATHERED`]) and `advisory`.
//!
//! **The ledger's key scheme is kept (C-15).** `iris/graduation.json` is read and written byte for byte as the frozen Python reads and writes
//! it (`json.dump(indent=1)`, schema version 2, the same fields, the same ids and hashes), so a row recorded by `iris graduation record` is
//! read equal by `python3 -m iris.graduation status` and the reverse (`tests/graduation_pair.rs`). A `private:` id is an HMAC-SHA256 of the
//! normalised url under THIS machine's key (`$IRIS_GRADUATION_KEY`, else `$XDG_CONFIG_HOME/iris/graduation.key`, else
//! `~/.config/iris/graduation.key`, mode 0600), as in the Python.
//!
//! **THE TRUST MODEL, PLAINLY (unchanged).** The ledger is a tracked, hand-editable, unsigned JSON file; validation rejects a row that
//! contradicts itself, a `fixture:` row whose file is gone or no longer hashes to what was recorded, a planted page and a duplicate, and
//! `record` derives `fired`, `observed` and `result` from a real run of the check on the page (the caller supplies the page and the label).
//! None of that stops a hand writing a self-consistent row: the control is that the file is tracked in git, so every row that lets a check
//! start blocking appears in a reviewed diff.
//!
//! A ledger that cannot be read or fails validation demotes every NON-grandfathered check to advisory and says so (`ledger_error`); a
//! grandfathered check keeps blocking. It never promotes one and never raises into a verdict.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iris_script::pyrepr;
use iris_state::dirs::Env;
use iris_state::json;
use iris_verdict::{pystr, Value};
use ring::{digest, hmac};

use crate::checks;

/// How many distinct unseen pages a check must have been right on, in a row.
pub const THRESHOLD: i64 = 20;
/// Of those, at least this many labelled `clean`, and at least this many labelled `defect`.
pub const MIN_CLEAN: i64 = 10;
pub const MIN_DEFECT: i64 = 3;
/// The last day a GRANDFATHERED entry may be dated: the day the rule landed.
pub const RULE_DATE: &str = "2026-10-06";
pub const SCHEMA_VERSION: i64 = 2;
pub const LABELS: [&str; 2] = ["clean", "defect"];
pub const LABEL_SOURCES: [&str; 2] = ["fixture", "human"];
pub const KINDS: [&str; 3] = ["fixture", "public", "private"];
pub const RESULTS: [&str; 3] = ["pass", "false-positive", "miss"];
const FIELDS: [&str; 13] = ["check", "page", "kind", "content_sha256", "label", "label_source", "observed", "fired", "result", "date", "iris", "run_at", "run_sha256"];

/// Checks that were ALREADY refusing verdicts when the rule landed, with the date each was grandfathered (`graduation.GRANDFATHERED`:
/// the commit, the reason and the evidence are the Python's and live in `iris/graduation.py` until it is retired). Pinned by
/// `tests/checks_contract.rs` against the extracted contract: adding a name here without the contract moving is red.
pub const GRANDFATHERED: &[(&str, &str)] = &[("contrast", "2026-10-06"), ("overflow", "2026-10-06"), ("occluded", "2026-10-06"), ("images", "2026-10-06"), ("unlabeled", "2026-10-06")];

/// `graduation.GATED_ARMS`: the checks whose arm asks the gate before it may return a `fail:`.
pub const GATED_ARMS: [&str; 5] = ["contrast", "images", "occluded", "overflow", "unlabeled"];

/// Fields a caller might try to hand `record` instead of letting the run decide them.
const MANUAL: [&str; 15] =
    ["--result", "--fired", "--observed", "--verdict", "--content-sha256", "--sha256", "--sha", "--hash", "--run-sha256", "--iris", "--date", "--run-at", "--kind", "--page", "--reason"];


/// A ledger entry or file that cannot be trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerError(pub String);

fn err<T>(m: impl Into<String>) -> Result<T, LedgerError> {
    Err(LedgerError(m.into()))
}

/// Where the ledger, the planted pages and the checkout live, and the world they are read in. A release binary finds them by layout
/// ([`Locations::discover`]); a conformance build and the tests name them.
pub struct Ctx<'a> {
    pub env: &'a dyn Env,
    /// The tracked ledger (`iris/graduation.json`).
    pub ledger: PathBuf,
    /// The planted pages (`iris/planted/`).
    pub planted_dir: PathBuf,
    /// The checkout a `fixture:` page lives in.
    pub root: PathBuf,
    /// "Now", as seconds since the epoch: a test pins it.
    pub now: fn() -> i64,
}

#[must_use]
pub fn system_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl<'a> Ctx<'a> {
    #[must_use]
    pub fn new(env: &'a dyn Env, ledger: PathBuf, planted_dir: PathBuf, root: PathBuf) -> Ctx<'a> {
        Ctx { env, ledger, planted_dir, root, now: system_now }
    }
}

// ---------------------------------------------------------------- civil time

/// `(year, month, day)` of a day count since 1970-01-01 (Howard Hinnant's `civil_from_days`).
#[must_use]
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The day count since 1970-01-01 of a civil date.
#[must_use]
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
    }
}

/// `strftime("%Y-%m-%dT%H:%M:%SZ")` of seconds since the epoch (UTC).
#[must_use]
pub fn utc_stamp(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn digits(s: &str, n: usize) -> Option<i64> {
    (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten()
}

/// `(y, m, d)` for a text `\d{4}-\d{2}-\d{2}` naming a real date (`datetime.date.fromisoformat`, year 1 and up).
fn ymd(text: &str) -> Option<(i64, i64, i64)> {
    let parts: Vec<&str> = text.split('-').collect();
    let [y, m, d] = parts.as_slice() else { return None };
    let (y, m, d) = (digits(y, 4)?, digits(m, 2)?, digits(d, 2)?);
    (y >= 1 && (1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m)).then_some((y, m, d))
}

fn valid_date(text: &Value, now: i64) -> bool {
    let Value::Str(t) = text else { return false };
    let Some((y, m, d)) = ymd(t) else { return false };
    days_from_civil(y, m, d) <= now.div_euclid(86_400) + 1
}

fn valid_run_at(text: &Value, now: i64) -> bool {
    let Value::Str(t) = text else { return false };
    let Some(body) = t.strip_suffix('Z') else { return false };
    let Some((date, time)) = body.split_once('T') else { return false };
    let Some((y, m, d)) = ymd(date) else { return false };
    let hms: Vec<&str> = time.split(':').collect();
    let [h, mi, s] = hms.as_slice() else { return false };
    let (Some(h), Some(mi), Some(s)) = (digits(h, 2), digits(mi, 2), digits(s, 2)) else { return false };
    if h > 23 || mi > 59 || s > 59 {
        return false;
    }
    days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + s <= now + 86_400
}

// ---------------------------------------------------------------- page ids

const LOCAL_SUFFIXES: [&str; 6] = [".local", ".localhost", ".internal", ".lan", ".home.arpa", ".ts.net"];

/// `socket.inet_aton`'s reading of a host as an IPv4 address (`127.1`, `0x7f.0.0.1`, `2130706433`), or `None`.
fn inet_aton(host: &str) -> Option<u32> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut nums: Vec<u64> = Vec::new();
    for p in &parts {
        let (digits, radix) = if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            (h, 16)
        } else if p.len() > 1 && p.starts_with('0') {
            (&p[1..], 8)
        } else {
            (*p, 10)
        };
        let digits = if digits.is_empty() && radix == 16 { "0" } else { digits };
        nums.push(u64::from_str_radix(digits, radix).ok()?);
    }
    let last = nums.len() - 1;
    let mut addr: u64 = 0;
    for (i, n) in nums.iter().enumerate() {
        if i < last {
            if *n > 255 {
                return None;
            }
            addr |= n << (8 * (3 - i));
        } else {
            let room = 8 * (4 - last as u32);
            if room < 64 && *n >= (1u64 << room) {
                return None;
            }
            addr |= n;
        }
    }
    u32::try_from(addr).ok()
}

#[derive(Clone, Copy)]
enum Ip {
    V4(u32),
    V6(u128),
}

/// `ipaddress.ip_address(host)`, else the legacy IPv4 spellings a browser also accepts.
fn ip_of(host: &str) -> Option<Ip> {
    if let Ok(a) = host.parse::<std::net::Ipv4Addr>() {
        return Some(Ip::V4(u32::from(a)));
    }
    if let Ok(a) = host.parse::<std::net::Ipv6Addr>() {
        return Some(Ip::V6(u128::from(a)));
    }
    inet_aton(host).map(Ip::V4)
}

fn in4(a: u32, net: u32, prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    a & mask == net & mask
}

fn in6(a: u128, net: u128, prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
    a & mask == net & mask
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from_be_bytes([a, b, c, d])
}

/// `ipaddress` of CPython 3.10.12: `is_private or is_loopback or is_link_local or is_unspecified or is_reserved or is_multicast`, plus CGNAT.
fn is_local_ip(ip: Ip) -> bool {
    match ip {
        Ip::V4(a) => {
            const PRIVATE: [(u8, u8, u8, u8, u32); 14] = [
                (0, 0, 0, 0, 8),
                (10, 0, 0, 0, 8),
                (127, 0, 0, 0, 8),
                (169, 254, 0, 0, 16),
                (172, 16, 0, 0, 12),
                (192, 0, 0, 0, 29),
                (192, 0, 0, 170, 31),
                (192, 0, 2, 0, 24),
                (192, 168, 0, 0, 16),
                (198, 18, 0, 0, 15),
                (198, 51, 100, 0, 24),
                (203, 0, 113, 0, 24),
                (240, 0, 0, 0, 4),
                (255, 255, 255, 255, 32),
            ];
            PRIVATE.iter().any(|&(x, y, z, w, p)| in4(a, v4(x, y, z, w), p)) || in4(a, v4(224, 0, 0, 0), 4) || in4(a, v4(100, 64, 0, 0), 10)
        }
        Ip::V6(a) => {
            // an IPv4-mapped address is judged as the IPv4 address it carries
            if in6(a, 0xffff_0000_0000, 96) {
                return is_local_ip(Ip::V4((a & 0xffff_ffff) as u32));
            }
            const PRIVATE: [(u128, u32); 9] = [
                (1, 128),
                (0, 128),
                (0x100u128 << 112, 64),
                (0x2001u128 << 112, 23),
                ((0x2001u128 << 112) | (2u128 << 96), 48),
                ((0x2001u128 << 112) | (0xdb8u128 << 96), 32),
                ((0x2001u128 << 112) | (0x10u128 << 96), 28),
                (0xfc00u128 << 112, 7),
                (0xfe80u128 << 112, 10),
            ];
            const RESERVED: [(u128, u32); 15] = [
                (0, 8),
                (0x0100u128 << 112, 8),
                (0x0200u128 << 112, 7),
                (0x0400u128 << 112, 6),
                (0x0800u128 << 112, 5),
                (0x1000u128 << 112, 4),
                (0x4000u128 << 112, 3),
                (0x6000u128 << 112, 3),
                (0x8000u128 << 112, 3),
                (0xa000u128 << 112, 3),
                (0xc000u128 << 112, 3),
                (0xe000u128 << 112, 4),
                (0xf000u128 << 112, 5),
                (0xf800u128 << 112, 6),
                (0xfe00u128 << 112, 9),
            ];
            let private = PRIVATE.iter().any(|&(n, p)| in6(a, n, p));
            let reserved = RESERVED.iter().any(|&(n, p)| in6(a, n, p));
            private || reserved || in6(a, 0xff00u128 << 112, 8)
        }
    }
}

/// `_is_local_host`: a host whose url must not be written to a tracked file.
#[must_use]
pub fn is_local_host(host: &str) -> bool {
    let lowered = pystr::lower(host);
    let h = lowered.trim_matches(|c| c == '[' || c == ']').trim_end_matches('.').to_string();
    if h.is_empty() || h == "localhost" || LOCAL_SUFFIXES.iter().any(|s| h.ends_with(s)) {
        return true;
    }
    if let Some(ip) = ip_of(&h) {
        return is_local_ip(ip);
    }
    !h.contains('.')
}

/// What `urllib.parse.urlsplit(url).{scheme, netloc, path, hostname, port}` read, or the `ValueError`'s message.
struct Split {
    scheme: String,
    netloc: String,
    path: String,
    hostname: Option<String>,
    port: Option<i64>,
    has_userinfo: bool,
}

fn urlsplit(url: &str) -> Result<Split, String> {
    let cleaned: String = url.trim_start_matches(|c: char| u32::from(c) <= 0x20).chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    let mut rest = cleaned.as_str();
    let mut scheme = String::new();
    if let Some(i) = rest.find(':') {
        if i > 0 && rest[..i].chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) && rest.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
            scheme = rest[..i].to_ascii_lowercase();
            rest = &rest[i + 1..];
        }
    }
    let mut netloc = String::new();
    if rest.starts_with("//") {
        let body = &rest[2..];
        let end = body.find(['/', '?', '#']).unwrap_or(body.len());
        netloc = body[..end].to_string();
        rest = &body[end..];
        if (netloc.contains('[') && !netloc.contains(']')) || (netloc.contains(']') && !netloc.contains('[')) {
            return Err("Invalid IPv6 URL".to_string());
        }
    }
    let mut path = rest;
    if let Some(i) = path.find('#') {
        path = &path[..i];
    }
    if let Some(i) = path.find('?') {
        path = &path[..i];
    }
    let hostinfo = netloc.rsplit_once('@').map_or(netloc.as_str(), |(_, h)| h);
    let (host, port_text) = match hostinfo.split_once('[') {
        Some((_, bracketed)) => {
            let (h, after) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            (h, after.split_once(':').map_or("", |(_, p)| p))
        }
        None => hostinfo.split_once(':').map_or((hostinfo, ""), |(h, p)| (h, p)),
    };
    let port = if port_text.is_empty() {
        None
    } else {
        // 3.10.12 reads a port only when it is ASCII digits (a sign, a space or an underscore is the `ValueError`)
        if !port_text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("Port could not be cast to integer value as {}", pystr::str_repr(port_text)));
        }
        let n: i128 = port_text.parse().unwrap_or(i128::MAX);
        if !(0..=65535).contains(&n) {
            return Err("Port out of range 0-65535".to_string());
        }
        Some(n as i64)
    };
    let hostname = (!host.is_empty()).then(|| pystr::lower(host));
    Ok(Split { scheme, has_userinfo: netloc.contains('@'), netloc, path: path.to_string(), hostname, port })
}

/// `normalise_url`: the stable form of a url, or a `LedgerError`. Drops query and fragment; refuses userinfo.
pub fn normalise_url(url: &Value) -> Result<String, LedgerError> {
    let Value::Str(raw) = url else { return err("a page url must be a non-empty string") };
    let stripped = raw.trim_matches(|c: char| pystr::is_space(c));
    if stripped.is_empty() {
        return err("a page url must be a non-empty string");
    }
    let parts = match urlsplit(stripped) {
        Ok(p) => p,
        Err(e) => {
            let shown: String = stripped.chars().take(80).collect();
            return err(format!("{} is not a url ({e})", pystr::str_repr(&shown)));
        }
    };
    let (scheme, host) = (parts.scheme.clone(), parts.hostname.clone());
    if !(scheme == "http" || scheme == "https") || host.is_none() {
        return err("only an http(s) url with a host can be recorded");
    }
    if parts.has_userinfo {
        return err("a url carrying userinfo (credentials) is never recorded");
    }
    let host = host.unwrap_or_default();
    let mut netloc = if host.contains(':') { format!("[{host}]") } else { host };
    if let Some(p) = parts.port {
        if p != 0 && !((scheme == "http" && p == 80) || (scheme == "https" && p == 443)) {
            netloc = format!("{netloc}:{p}");
        }
    }
    let path = if parts.path.is_empty() { "/" } else { parts.path.as_str() };
    let _ = &parts.netloc;
    Ok(format!("{scheme}://{netloc}{path}"))
}

/// `public_id`: `url:<normalised>` for a public page. A local or private host is refused.
pub fn public_id(url: &Value) -> Result<String, LedgerError> {
    let norm = normalise_url(url)?;
    let split = urlsplit(&norm).map_err(LedgerError)?;
    let host = split.hostname.unwrap_or_default();
    if is_local_host(&host) {
        return err(format!("{host} is a local or private host: record it as a private page, which stores an opaque keyed id and no url"));
    }
    Ok(format!("url:{norm}"))
}

// ---- the per-machine key behind a private page's id

/// Where this machine's private-page key lives: OUTSIDE the checkout. `IRIS_GRADUATION_KEY` names a file instead.
#[must_use]
pub fn key_path(env: &dyn Env) -> PathBuf {
    if let Some(e) = env.get("IRIS_GRADUATION_KEY").filter(|e| e.starts_with('/')) {
        return PathBuf::from(e);
    }
    let base = env.get("XDG_CONFIG_HOME").filter(|b| b.starts_with('/')).unwrap_or_else(|| format!("{}/.config", env.get("HOME").unwrap_or_default()));
    PathBuf::from(base).join("iris").join("graduation.key")
}

fn secret(env: &dyn Env) -> Result<Vec<u8>, LedgerError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let path = key_path(env);
    for _ in 0..2 {
        match fs::read(&path) {
            Ok(raw) => {
                let raw = raw.trim_ascii().to_vec();
                if raw.len() < 32 {
                    return err(format!(
                        "the private-page key {} is too short to use; delete it to make a new one (every private id on the ledger will then read as a different page)",
                        path.display()
                    ));
                }
                return Ok(raw);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return err(format!("cannot read the private-page key {}: {e}", path.display())),
        }
        let made = (|| -> std::io::Result<()> {
            let dir = path.parent().unwrap_or(Path::new("."));
            fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            let tmp = dir.join(format!(".graduation-key-{}-{}", std::process::id(), system_now()));
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            let mut bytes = [0u8; 32];
            let mut rng = fs::File::open("/dev/urandom")?;
            std::io::Read::read_exact(&mut rng, &mut bytes)?;
            f.write_all(hex(&bytes).as_bytes())?;
            drop(f);
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
            let linked = fs::hard_link(&tmp, &path);
            let _ = fs::remove_file(&tmp);
            match linked {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
                _ => Ok(()),
            }
        })();
        if let Err(e) = made {
            return err(format!("cannot create the private-page key {}: {e}", path.display()));
        }
    }
    err(format!("the private-page key {} could not be created", path.display()))
}

#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn keyed(env: &dyn Env, domain: &str, text: &str) -> Result<String, LedgerError> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret(env)?);
    let mut msg = domain.as_bytes().to_vec();
    msg.push(0);
    msg.extend_from_slice(text.as_bytes());
    Ok(hex(hmac::sign(&key, &msg).as_ref()))
}

/// `private_id`: `private:<16 hex>`, an HMAC of the normalised url under THIS machine's key.
pub fn private_id(env: &dyn Env, url: &Value) -> Result<String, LedgerError> {
    let norm = normalise_url(url)?;
    Ok(format!("private:{}", &keyed(env, "id", &norm)?[..16]))
}

/// A private page's content hash, keyed too.
pub fn private_content_sha(env: &dyn Env, content_sha: &str) -> Result<String, LedgerError> {
    keyed(env, "content", content_sha)
}

/// `fixture_id`: `fixture:<repo-relative posix path>` for a page inside the checkout.
pub fn fixture_id(path: &Path, root: &Path) -> Result<String, LedgerError> {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let real = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    match real.strip_prefix(&root) {
        Ok(rel) if !rel.as_os_str().is_empty() => Ok(format!("fixture:{}", rel.to_string_lossy().replace('\\', "/"))),
        _ => err(format!("a fixture page must live inside the repo (so its id is stable and its bytes are tracked): {}", path.display())),
    }
}

// ---- what a page's content hash is

/// `normalise_content`: HTML comments dropped and every run of whitespace collapsed to one space.
#[must_use]
pub fn normalise_content(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("<!--") {
        match rest[at + 4..].find("-->") {
            Some(end) => {
                out.push_str(&rest[..at]);
                out.push(' ');
                rest = &rest[at + 4 + end + 3..];
            }
            None => break,
        }
    }
    out.push_str(rest);
    out.split(pystr::is_space).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

#[must_use]
pub fn content_sha(text: &str) -> String {
    sha256_hex(normalise_content(text).as_bytes())
}

fn file_content_sha(path: &Path) -> std::io::Result<String> {
    Ok(content_sha(&String::from_utf8_lossy(&crate::assets::read(path)?)))
}

/// `planted_seen`: (ids, hashes) of every planted fixture, each hash in BOTH forms (raw bytes and normalised content).
#[must_use]
pub fn planted_seen(ctx: &Ctx<'_>) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut ids, mut hashes) = (BTreeSet::new(), BTreeSet::new());
    let Some(mut names) = crate::assets::list_dir(&ctx.planted_dir) else { return (ids, hashes) };
    names.sort();
    for name in names {
        let path = ctx.planted_dir.join(&name);
        if !crate::assets::is_file(&path) {
            continue;
        }
        if let Ok(raw) = crate::assets::read(&path) {
            hashes.insert(sha256_hex(&raw));
            hashes.insert(content_sha(&String::from_utf8_lossy(&raw)));
        }
        // the compiled-in pages keep the id the checkout gave them, whatever root a record names (`--ledger`)
        let id = if crate::assets::is_embedded(&ctx.planted_dir) { Ok(format!("fixture:iris/planted/{}", name.to_string_lossy())) } else { fixture_id(&path, &ctx.root) };
        if let Ok(id) = id {
            ids.insert(id);
        }
    }
    (ids, hashes)
}

// ---------------------------------------------------------------- entries

/// `derive_result`: pass / false-positive / miss from the label and whether the check fired.
#[must_use]
pub fn derive_result(label: &str, fired: bool) -> &'static str {
    if label == "clean" {
        if fired { "false-positive" } else { "pass" }
    } else if fired {
        "pass"
    } else {
        "miss"
    }
}

/// `fail_verdict_of`: the registry's word, else the `fail:<name>` convention.
#[must_use]
pub fn fail_verdict_of(name: &str) -> String {
    checks::get(name).map_or_else(|| format!("fail:{name}"), |c| c.fail_verdict.to_string())
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `run_fingerprint`: sha256 over what one real run said (sorted keys, compact separators, ASCII).
#[must_use]
pub fn run_fingerprint(entry_like: &Value) -> String {
    const KEYS: [&str; 8] = ["advisories", "check", "content_sha256", "iris", "observed", "page", "reason", "run_at"];
    let mut body = String::from("{");
    for (i, k) in KEYS.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&format!("\"{k}\":"));
        compact(&mut body, entry_like.get(k).unwrap_or(&Value::Null));
    }
    body.push('}');
    sha256_hex(body.as_bytes())
}

fn compact(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::BigInt(d) => out.push_str(d),
        Value::Float(f) => out.push_str(&pystr::float_repr(*f)),
        Value::Str(s) => {
            out.push('"');
            out.push_str(&pystr::json_inner(s, true));
            out.push('"');
        }
        Value::List(items) => {
            out.push('[');
            for (i, x) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                compact(out, x);
            }
            out.push(']');
        }
        Value::Dict(items) => {
            let mut sorted: Vec<&(String, Value)> = items.iter().collect();
            sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (k, x)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&pystr::json_inner(k, true));
                out.push_str("\":");
                compact(out, x);
            }
            out.push('}');
        }
    }
}

fn one_line(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Str(s)) if !s.trim_matches(|c: char| pystr::is_space(c)).is_empty() && pystr::len(s) <= 300 && !s.chars().any(|c| (c as u32) < 32))
}

fn r(v: &Value) -> String {
    pyrepr::repr_or_big(v)
}

fn tuple_repr(items: &[&str]) -> String {
    format!("({}{})", items.iter().map(|s| pystr::str_repr(s)).collect::<Vec<_>>().join(", "), if items.len() == 1 { "," } else { "" })
}

fn list_repr(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| pystr::str_repr(s)).collect::<Vec<_>>().join(", "))
}

/// `validate_entry`: raise `LedgerError` unless `entry` is a well-formed, self-consistent ledger row.
pub fn validate_entry(ctx: &Ctx<'_>, entry: &Value, planted: &(BTreeSet<String>, BTreeSet<String>)) -> Result<(), LedgerError> {
    let Value::Dict(pairs) = entry else { return err(format!("an entry must be an object, got {}", pyrepr::type_name(entry))) };
    let mut extra: Vec<String> = pairs.iter().map(|(k, _)| k.clone()).filter(|k| !FIELDS.contains(&k.as_str())).collect();
    extra.sort();
    let missing: Vec<String> = FIELDS.iter().filter(|f| entry.get(f).is_none()).map(|f| (*f).to_string()).collect();
    if !missing.is_empty() || !extra.is_empty() {
        let said = |v: &Vec<String>| if v.is_empty() { "none".to_string() } else { list_repr(v) };
        return err(format!("entry has missing field(s) {} and unknown field(s) {}", said(&missing), said(&extra)));
    }
    let g = |k: &str| entry.get(k).unwrap_or(&Value::Null);
    for f in ["check", "page", "observed", "iris"] {
        if !one_line(entry.get(f)) {
            return err(format!("{f} must be a short single-line string, got {}", r(g(f))));
        }
    }
    let check = g("check").as_str().unwrap_or("");
    let name_ok = {
        let mut cs = check.chars();
        cs.next().is_some_and(|c| c.is_ascii_lowercase()) && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    if !name_ok {
        return err(format!("check {} is not a check name", pystr::str_repr(check)));
    }
    let kind = g("kind");
    let Some(kind_s) = kind.as_str().filter(|k| KINDS.contains(k)) else {
        return err(format!("kind {} is not one of {}", r(kind), tuple_repr(&KINDS)));
    };
    let prefix = match kind_s {
        "fixture" => "fixture:",
        "public" => "url:",
        _ => "private:",
    };
    let page = g("page").as_str().unwrap_or("");
    if !page.starts_with(prefix) || page == prefix {
        return err(format!("a {kind_s} page's id must start {}, got {}", pystr::str_repr(prefix), pystr::str_repr(page)));
    }
    if kind_s == "private" && !(page.starts_with("private:") && is_hex(&page["private:".len()..], 16)) {
        return err("a private page's id must be private:<16 hex>, never a url or route");
    }
    if kind_s == "public" {
        let url = Value::Str(page["url:".len()..].to_string());
        public_id(&url)?;
        if page != format!("url:{}", normalise_url(&url)?) {
            return err("a public page's id must be its normalised url");
        }
    }
    let sha = g("content_sha256");
    let Some(sha_s) = sha.as_str().filter(|s| is_hex(s, 64)) else { return err("content_sha256 must be 64 lowercase hex characters") };
    let label = g("label");
    let Some(label_s) = label.as_str().filter(|l| LABELS.contains(l)) else { return err(format!("label {} is not one of {}", r(label), tuple_repr(&LABELS))) };
    let source = g("label_source");
    if !source.as_str().is_some_and(|s| LABEL_SOURCES.contains(&s)) {
        return err(format!("label_source {} is not one of {}: the check's own output is never its label", r(source), tuple_repr(&LABEL_SOURCES)));
    }
    let Value::Bool(fired) = g("fired") else { return err(format!("fired must be true or false, got {}", r(g("fired")))) };
    let result = g("result");
    let Some(result_s) = result.as_str().filter(|x| RESULTS.contains(x)) else { return err(format!("result {} is not one of {}", r(result), tuple_repr(&RESULTS))) };
    if result_s != derive_result(label_s, *fired) {
        return err(format!(
            "result {} contradicts label {} with fired={} (it must be {}): a result is derived, never declared",
            pystr::str_repr(result_s),
            pystr::str_repr(label_s),
            if *fired { "True" } else { "False" },
            pystr::str_repr(derive_result(label_s, *fired))
        ));
    }
    let fv = fail_verdict_of(check);
    let observed = g("observed").as_str().unwrap_or("");
    if observed == fv {
        if !*fired {
            return err(format!("observed {} says {check} fired on this page but fired is false: the row contradicts itself", pystr::str_repr(observed)));
        }
    } else if observed != "pass" {
        return err(format!(
            "observed {} is neither 'pass' nor {}: a run whose verdict was anything else says nothing about this check and is never recorded",
            pystr::str_repr(observed),
            pystr::str_repr(&fv)
        ));
    }
    let now = (ctx.now)();
    if !valid_date(g("date"), now) {
        return err(format!("date {} is not a real YYYY-MM-DD date no later than tomorrow", r(g("date"))));
    }
    let date = g("date").as_str().unwrap_or("");
    if !valid_run_at(g("run_at"), now) || g("run_at").as_str().is_none_or(|t| t.get(..10) != Some(date)) {
        return err(format!("run_at {} is not a UTC timestamp (YYYY-MM-DDTHH:MM:SSZ) on the entry's date {}", r(g("run_at")), date));
    }
    if !g("run_sha256").as_str().is_some_and(|s| is_hex(s, 64) && s != "0".repeat(64)) {
        return err("run_sha256 must be the 64-hex fingerprint of a real run");
    }
    if planted.0.contains(page) || planted.1.contains(sha_s) {
        return err(format!("{page} is one of the planted fixtures the check was built and proven on, so it is not an unseen page"));
    }
    if kind_s == "fixture" {
        check_fixture_file(ctx, page, sha_s)?;
    }
    Ok(())
}

fn check_fixture_file(ctx: &Ctx<'_>, page: &str, sha: &str) -> Result<(), LedgerError> {
    let rel = &page["fixture:".len()..];
    let base = fs::canonicalize(&ctx.root).unwrap_or_else(|_| ctx.root.clone());
    let path = fs::canonicalize(base.join(rel)).unwrap_or_else(|_| base.join(rel));
    if rel.starts_with('/') || rel.split('/').any(|p| p == "..") || !path.starts_with(&base) {
        return err(format!("fixture page {} is not a path inside the repo", pystr::str_repr(rel)));
    }
    if !path.is_file() {
        return err(format!("fixture page {rel} does not exist in this checkout: a row cannot name a file that is not there"));
    }
    if file_content_sha(&path).ok().as_deref() != Some(sha) {
        return err(format!("fixture page {rel} no longer has the content that was recorded (its hash differs): the row describes a page that is gone, so it must be re-recorded"));
    }
    Ok(())
}

/// `validate`: validate a whole ledger. Returns its entries.
pub fn validate<'v>(ctx: &Ctx<'_>, data: &'v Value) -> Result<&'v [Value], LedgerError> {
    let Value::Dict(top) = data else { return err("the ledger must be a JSON object") };
    let version = data.get("version");
    if version != Some(&Value::Int(SCHEMA_VERSION)) {
        return err(format!("ledger version is {}, this iris reads {SCHEMA_VERSION}", version.map_or("None".to_string(), r)));
    }
    let mut unknown: Vec<String> = top.iter().map(|(k, _)| k.clone()).filter(|k| k != "version" && k != "pages").collect();
    if !unknown.is_empty() {
        unknown.sort();
        return err(format!("unknown top-level key(s): {}", list_repr(&unknown)));
    }
    let Some(Value::List(pages)) = data.get("pages") else { return err("`pages` must be a list") };
    let planted = planted_seen(ctx);
    let (mut seen_id, mut seen_sha) = (BTreeSet::new(), BTreeSet::new());
    for (i, entry) in pages.iter().enumerate() {
        validate_entry(ctx, entry, &planted).map_err(|e| LedgerError(format!("pages[{i}]: {}", e.0)))?;
        let s = |k: &str| entry.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (kid, ksha) = ((s("check"), s("page")), (s("check"), s("content_sha256")));
        if seen_id.contains(&kid) {
            return err(format!("pages[{i}]: page {} is recorded twice for {}", kid.1, kid.0));
        }
        if seen_sha.contains(&ksha) {
            return err(format!("pages[{i}]: a page with the same content as {} is already recorded for {}: the same page counts once", kid.1, kid.0));
        }
        seen_id.insert(kid);
        seen_sha.insert(ksha);
    }
    Ok(pages)
}

fn empty_ledger() -> Value {
    Value::Dict(vec![("version".to_string(), Value::Int(SCHEMA_VERSION)), ("pages".to_string(), Value::List(Vec::new()))])
}

/// `load`: the validated ledger. A missing file is an empty ledger.
pub fn load(ctx: &Ctx<'_>, path: &Path) -> Result<Value, LedgerError> {
    let bytes = match crate::assets::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(empty_ledger()),
        Err(e) => return err(format!("cannot read {}: {e}", path.display())),
    };
    let data = json::loads(&bytes).map_err(|e| LedgerError(format!("cannot parse {}: {e:?}", path.display())))?;
    validate(ctx, &data)?;
    Ok(data)
}

// ---------------------------------------------------------------- status

/// `streak`: the trailing run of entries since the last false-positive or miss.
#[must_use]
pub fn streak<'a>(entries: &[&'a Value]) -> Vec<&'a Value> {
    let mut run: Vec<&Value> = Vec::new();
    for e in entries {
        if e.get("result").and_then(Value::as_str) == Some("pass") {
            run.push(e);
        } else {
            run.clear();
        }
    }
    run
}

/// One check's standing, in the key order of the Python's dict.
#[derive(Clone, Debug, PartialEq)]
pub struct Status {
    pub check: String,
    pub state: &'static str,
    pub blocks: bool,
    pub recorded: i64,
    pub streak: i64,
    pub streak_clean: i64,
    pub streak_defect: i64,
    pub failures: i64,
    pub grandfathered: bool,
    pub ledger_error: Option<String>,
    pub remaining: i64,
}

impl Status {
    #[must_use]
    pub fn to_value(&self) -> Value {
        let i = Value::Int;
        Value::Dict(vec![
            ("check".to_string(), Value::Str(self.check.clone())),
            ("state".to_string(), Value::Str(self.state.to_string())),
            ("blocks".to_string(), Value::Bool(self.blocks)),
            ("recorded".to_string(), i(self.recorded)),
            ("streak".to_string(), i(self.streak)),
            ("streak_clean".to_string(), i(self.streak_clean)),
            ("streak_defect".to_string(), i(self.streak_defect)),
            ("failures".to_string(), i(self.failures)),
            ("threshold".to_string(), i(THRESHOLD)),
            ("min_clean".to_string(), i(MIN_CLEAN)),
            ("min_defect".to_string(), i(MIN_DEFECT)),
            ("grandfathered".to_string(), Value::Bool(self.grandfathered)),
            ("ledger_error".to_string(), self.ledger_error.clone().map_or(Value::Null, Value::Str)),
            ("remaining".to_string(), i((THRESHOLD - self.streak).max(0))),
        ])
    }
}

/// `status`: what the rule says about one check. NEVER raises, whatever is wrong with the ledger.
#[must_use]
pub fn status(ctx: &Ctx<'_>, name: &str) -> Status {
    let (pages, ledger_error) = match load(ctx, &ctx.ledger) {
        Ok(Value::Dict(d)) => (d.into_iter().find(|(k, _)| k == "pages").map(|(_, v)| v), None),
        Ok(_) => (None, None),
        Err(e) => (None, Some(e.0)),
    };
    let all: Vec<Value> = match pages {
        Some(Value::List(l)) => l,
        _ => Vec::new(),
    };
    let mine: Vec<&Value> = all.iter().filter(|e| e.get("check").and_then(Value::as_str) == Some(name)).collect();
    let run = streak(&mine);
    let clean = run.iter().filter(|e| e.get("label").and_then(Value::as_str) == Some("clean")).count() as i64;
    let defect = run.len() as i64 - clean;
    let failures = mine.iter().filter(|e| e.get("result").and_then(Value::as_str) != Some("pass")).count() as i64;
    let earned = run.len() as i64 >= THRESHOLD && clean >= MIN_CLEAN && defect >= MIN_DEFECT;
    let gf = GRANDFATHERED.iter().any(|(n, _)| *n == name);
    let state = if earned {
        "graduated"
    } else if gf {
        "grandfathered"
    } else {
        "advisory"
    };
    Status {
        check: name.to_string(),
        state,
        blocks: state != "advisory",
        recorded: mine.len() as i64,
        streak: run.len() as i64,
        streak_clean: clean,
        streak_defect: defect,
        failures,
        grandfathered: gf,
        ledger_error,
        remaining: (THRESHOLD - run.len() as i64).max(0),
    }
}

/// `blocks`: does `name`'s `fail:` refuse a verdict? A grandfathered check blocks without the ledger being read at all.
#[must_use]
pub fn blocks(ctx: &Ctx<'_>, name: &str) -> bool {
    GRANDFATHERED.iter().any(|(n, _)| *n == name) || status(ctx, name).blocks
}

/// `arm_blocks`: THE call an arm of the judge makes before returning a `fail:`. A name outside [`GATED_ARMS`] is an error, never a verdict.
///
/// # Errors
/// The arm named a check the gate was never told about.
pub fn arm_blocks(ctx: &Ctx<'_>, name: &str) -> Result<bool, LedgerError> {
    if !GATED_ARMS.contains(&name) {
        return err(format!("{} asked the graduation gate but is not in graduation.GATED_ARMS: add it there (and to the registry) in the same change as its arm", pystr::str_repr(name)));
    }
    Ok(blocks(ctx, name))
}

/// `advisory_sentence`: the sentence that rides on `reason` when `name`'s finding is advisory.
#[must_use]
pub fn advisory_sentence(ctx: &Ctx<'_>, name: &str, verdict: &str, reason: &str) -> String {
    let st = status(ctx, name);
    let why = match &st.ledger_error {
        Some(e) => format!("its ledger could not be read ({e})"),
        None => format!("it has been right on {} of the {THRESHOLD} unseen pages it needs in a row, with at least {MIN_CLEAN} clean and {MIN_DEFECT} defective", st.streak),
    };
    format!("advisory, does NOT block: {name} would report {verdict} here ({reason}), but {why}, so this finding has not earned the right to refuse a verdict")
}

// ---------------------------------------------------------------- recording

/// What this binary says it is, for a recorded row's `iris` field: the crate version, plus `+<stamp>` when the BUILDER stamped the build (`IRIS_BUILD_ID=<short sha>` in the environment of
/// `cargo build`, read by `option_env!`, which cargo tracks), else `+unknown-build`. The frozen Python read `git` in its own checkout because the code that ran and the ledger's home were
/// one tree; with `--ledger` they are not (the ledger may sit in another checkout than the one this binary was built from), so a sha read there would name a commit whose check code did not
/// run the proof, in an append-only row. Nothing is borrowed from the ledger's repo: an unknown build says so.
#[must_use]
pub fn iris_version() -> String {
    build_identity(option_env!("IRIS_BUILD_ID"))
}

/// [`iris_version`] for a given stamp (a test names one): a blank stamp is no stamp.
#[must_use]
pub fn build_identity(stamp: Option<&str>) -> String {
    let version = env!("CARGO_PKG_VERSION");
    match stamp.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => format!("{version}+{id}"),
        None => format!("{version}+unknown-build"),
    }
}

/// `fired_from`: `(fired, why_not)`: did the check fire on this verify result, or why it cannot be said.
#[must_use]
pub fn fired_from(result: &Value, fail_verdict: &str) -> (Option<bool>, Option<String>) {
    let verdict = result.get("verdict").and_then(Value::as_str);
    let advised = matches!(result.get("advisories"), Some(Value::List(a)) if a.iter().any(|x| x.get("verdict").and_then(Value::as_str) == Some(fail_verdict)));
    if verdict == Some(fail_verdict) || advised {
        if verdict != Some("pass") && verdict != Some(fail_verdict) {
            return (None, Some(format!("the verdict was {}, which outranks this check's finding", verdict.unwrap_or("None"))));
        }
        return (Some(true), None);
    }
    if verdict == Some("pass") {
        return (Some(false), None);
    }
    (None, Some(format!("the verdict was {}, so iris could not give a clean reading of this check on this page and it says nothing either way", verdict.unwrap_or("None"))))
}

/// `build_entry`: the ledger row for one verify result: fired, observed and result all DERIVED from the run's own `result`.
#[allow(clippy::too_many_arguments)]
pub fn build_entry(name: &str, page: &str, kind: &str, sha: &str, label: &str, label_source: &str, result: &Value, fail_verdict: &str, now: i64, version: &str) -> Result<Value, LedgerError> {
    let (fired, why) = fired_from(result, fail_verdict);
    let Some(fired) = fired else { return err(why.unwrap_or_default()) };
    let run_at = utc_stamp(now);
    let s = |x: &str| Value::Str(x.to_string());
    let observed = result.get("verdict").cloned().unwrap_or(Value::Null);
    let mut row = Value::dict(vec![
        ("check".into(), s(name)),
        ("page".into(), s(page)),
        ("kind".into(), s(kind)),
        ("content_sha256".into(), s(sha)),
        ("label".into(), s(label)),
        ("label_source".into(), s(label_source)),
        ("observed".into(), observed),
        ("fired".into(), Value::Bool(fired)),
        ("result".into(), s(derive_result(label, fired))),
        ("date".into(), s(&run_at[..10])),
        ("iris".into(), s(version)),
        ("run_at".into(), s(&run_at)),
    ]);
    let mut like = row.clone();
    like.insert("reason", result.get("reason").cloned().unwrap_or(Value::Null));
    like.insert("advisories", result.get("advisories").cloned().filter(|a| matches!(a, Value::List(l) if !l.is_empty())).unwrap_or(Value::List(Vec::new())));
    row.insert("run_sha256", Value::Str(run_fingerprint(&like)));
    Ok(row)
}

/// An exclusive lock on `<ledger>.lock`, released on drop. Polls rather than blocks forever.
struct LedgerLock(i32);

impl LedgerLock {
    fn take(path: &Path, wait: Duration) -> Result<LedgerLock, LedgerError> {
        use std::os::unix::ffi::OsStrExt;
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let c = std::ffi::CString::new(Path::new(&lock_path).as_os_str().as_bytes()).map_err(|_| LedgerError("the ledger path holds a NUL".to_string()))?;
        // SAFETY: `open` with a NUL-terminated path and plain flags.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC, 0o600) };
        if fd < 0 {
            return err(format!("cannot open {}: {}", Path::new(&lock_path).display(), std::io::Error::last_os_error()));
        }
        let end = Instant::now() + wait;
        loop {
            // SAFETY: `fd` is a descriptor this function owns.
            if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(LedgerLock(fd));
            }
            if Instant::now() >= end {
                // SAFETY: closing the descriptor opened above.
                unsafe { libc::close(fd) };
                return err(format!("another `record` holds {}.lock and did not let go in {}s: nothing was written", path.display(), wait.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        // SAFETY: closing the descriptor this guard owns releases the lock.
        unsafe { libc::close(self.0) };
    }
}

/// What `record` says when the ledger is the one compiled into the binary: a row appended to bytes in an executable would be lost, and a quiet loss is a false record.
pub const EMBEDDED_LEDGER_REFUSAL: &str = "this iris carries its graduation ledger inside the binary (the tracked iris/graduation.json it was built from) and cannot append to it; nothing was recorded. Pass --ledger PATH to write the row to a ledger file you name (in a checkout: iris/graduation.json, reviewed in a PR; the next build embeds the result), or --dry-run to see the row a run would record";

/// The root a `--ledger PATH` record judges `fixture:` pages against: the repo the ledger sits in (`<root>/iris/graduation.json`, as the frozen Python's `LEDGER_PATH` sits), else its own directory.
fn ledger_root(ledger: &Path) -> PathBuf {
    let dir = ledger.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    if dir.file_name().is_some_and(|n| n == "iris") { dir.parent().map_or(dir.clone(), Path::to_path_buf) } else { dir }
}

/// `append`: validate `entry` against the ledger and append it, under an exclusive lock, atomically.
pub fn append(ctx: &Ctx<'_>, entry: &Value) -> Result<(), LedgerError> {
    let path = &ctx.ledger;
    if crate::assets::is_embedded_ledger(path) {
        return err(EMBEDDED_LEDGER_REFUSAL);
    }
    let _lock = LedgerLock::take(path, Duration::from_secs(60))?;
    let data = load(ctx, path)?;
    let mut pages = match data.get("pages") {
        Some(Value::List(l)) => l.clone(),
        _ => Vec::new(),
    };
    pages.push(entry.clone());
    let candidate = Value::Dict(vec![("version".to_string(), Value::Int(SCHEMA_VERSION)), ("pages".to_string(), Value::List(pages))]);
    validate(ctx, &candidate)?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".graduation-{}-{}.json", std::process::id(), (ctx.now)()));
    let write = || -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(json::dumps_indent(&candidate, 1).as_bytes())?;
        f.write_all(b"\n")?;
        f.flush()?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        LedgerError(format!("cannot write {}: {e}", path.display()))
    })
}

// ---------------------------------------------------------------- the entry point

/// What an entry point answers: exactly what `python3 -m iris.graduation` writes and returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Out {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

pub const USAGE: &str = "usage: iris graduation status [CHECK ...] [--json]
       iris graduation record CHECK (--file PATH | --url URL | --private URL)
                   --label clean|defect --label-source fixture|human [--ledger PATH] [--dry-run]

  status   each check's state (graduated, grandfathered, advisory) from the ledger.
  record   RUN one page through the real ritual with the check switched on, and append what
           that run said. fired, observed and result are DERIVED from the run; the only things
           you supply are the page and the label (your claim about the page, never the check's
           own output). There is no flag to enter a result, a verdict or a hash, and passing
           one is refused. --file is a page inside this repo (id fixture:<path>, hash of its
           normalised content); --url a public page (id url:<normalised>); --private a local or
           private app's page (an id keyed with this machine's secret, no url stored). For --url
           and --private the content hash is of the DOM the browser rendered in that same run.
           Refuses a page already recorded (by id or by content), a planted fixture, and a run
           iris could not read cleanly. --ledger PATH names the ledger file the row is appended
           to (a release binary carries its ledger inside itself, read only, so a row is written
           ONLY where --ledger names). Exit 0 recorded, 1 refused, 2 usage.";

fn print_status(rows: &[Status], as_json: bool) -> String {
    if as_json {
        return format!("{}\n", json::dumps_indent2(&Value::List(rows.iter().map(Status::to_value).collect())));
    }
    let mut out = String::new();
    for st in rows {
        let gf = if st.grandfathered { format!(" (grandfathered {})", GRANDFATHERED.iter().find(|(n, _)| *n == st.check).map_or("", |(_, d)| d)) } else { String::new() };
        out.push_str(&format!(
            "{:<10} {:<13} blocks={:<5} streak {:>2}/{THRESHOLD} (clean {}/{MIN_CLEAN}, defect {}/{MIN_DEFECT}), {} failure(s) recorded{gf}\n",
            st.check,
            st.state,
            if st.blocks { "True" } else { "False" },
            st.streak,
            st.streak_clean,
            st.streak_defect,
            st.failures
        ));
        if let Some(e) = &st.ledger_error {
            out.push_str(&format!("           LEDGER ERROR: {e}\n"));
        }
    }
    out
}

/// `cmd_status`.
#[must_use]
pub fn cmd_status(ctx: &Ctx<'_>, argv: &[String]) -> Out {
    let as_json = argv.iter().any(|a| a == "--json");
    let names: Vec<&String> = argv.iter().filter(|a| !a.starts_with("--")).collect();
    let known = checks::names();
    let unknown: Vec<&str> = names.iter().map(|n| n.as_str()).filter(|n| !known.contains(n)).collect();
    if !unknown.is_empty() {
        return Out { stdout: String::new(), stderr: format!("unknown check(s): {} (known: {})\n", unknown.join(", "), known.join(", ")), code: 2 };
    }
    let rows: Vec<Status> = if names.is_empty() { known.iter().map(|n| status(ctx, n)).collect() } else { names.iter().map(|n| status(ctx, n)).collect() };
    let bad = rows.iter().any(|r| r.ledger_error.is_some());
    Out { stdout: print_status(&rows, as_json), stderr: String::new(), code: i32::from(bad) }
}

/// One page run through the real ritual with the check switched on (`_serve_and_verify`): the verify result and the DOM the browser rendered.
pub trait Verifier {
    /// # Errors
    /// Nothing could be looked at (no browser, no slot, the browser failed): the message is the refusal.
    fn verify(&mut self, check: &str, target: &str, is_file: bool) -> Result<(Value, Option<String>), LedgerError>;
    /// `_source_planted`'s raw fetch of a url's response (best effort: `None` when it cannot be had).
    fn fetch_raw(&mut self, url: &str) -> Option<Vec<u8>>;
}

/// `cmd_record`.
#[allow(clippy::too_many_lines)]
pub fn cmd_record(ctx: &Ctx<'_>, argv: &[String], verifier: &mut dyn Verifier) -> Out {
    let usage_err = || Out { stdout: String::new(), stderr: format!("{USAGE}\n"), code: 2 };
    let mut opts: Vec<(String, String)> = Vec::new();
    let (mut dry, mut name): (bool, Option<String>) = (false, None);
    let flags = ["--file", "--url", "--private", "--label", "--label-source", "--ledger"];
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        let head = a.split('=').next().unwrap_or(a);
        if MANUAL.contains(&head) {
            return Out { stdout: String::new(), stderr: format!("refused: `record` derives {head} from a real run of the check on the page and never accepts it by hand; supply only the page and --label\n"), code: 2 };
        }
        if a == "--dry-run" {
            dry = true;
        } else if flags.contains(&a) && i + 1 < argv.len() {
            let v = argv[i + 1].clone();
            if let Some(slot) = opts.iter_mut().find(|(k, _)| k == a) {
                slot.1 = v;
            } else {
                opts.push((a.to_string(), v));
            }
            i += 1;
        } else if !a.starts_with("--") && name.is_none() {
            name = Some(a.to_string());
        } else {
            return usage_err();
        }
        i += 1;
    }
    let opt = |k: &str| opts.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str());
    let sources = ["--file", "--url", "--private"].iter().filter(|k| opt(k).is_some()).count();
    let (Some(name), Some(label), Some(label_source)) = (name, opt("--label"), opt("--label-source")) else { return usage_err() };
    if sources != 1 {
        return usage_err();
    }
    let known = checks::names();
    if !known.contains(&name.as_str()) {
        return Out { stdout: String::new(), stderr: format!("unknown check {} (known: {})\n", pystr::str_repr(&name), known.join(", ")), code: 2 };
    }
    let chk = checks::get(&name).expect("a known check");
    let refused = |e: LedgerError| Out { stdout: String::new(), stderr: format!("refused: {}\n", e.0), code: 1 };
    // `--ledger PATH`: the ONE way a row is written when the binary's own ledger is the compiled-in one. It names the file `load`, `validate` and `append` work on, and the repo its
    // `fixture:` pages live in; everything else (the planted-page refusal, the proof, the row's shape and its order) is the same code as without it.
    let named: Ctx<'_>;
    let ctx = match opt("--ledger") {
        Some("") => return usage_err(),
        Some(p) => {
            let ledger = std::path::absolute(p).unwrap_or_else(|_| PathBuf::from(p));
            named = Ctx { env: ctx.env, root: ledger_root(&ledger), ledger, planted_dir: ctx.planted_dir.clone(), now: ctx.now };
            &named
        }
        None => ctx,
    };
    // BEFORE any browser: a run whose row cannot be kept is wasted work and a lost claim
    if !dry && crate::assets::is_embedded_ledger(&ctx.ledger) {
        return refused(LedgerError(EMBEDDED_LEDGER_REFUSAL.to_string()));
    }
    let mut run = || -> Result<(Value, Vec<String>), LedgerError> {
        let (page, kind, target, is_file, mut sha): (String, &str, String, bool, Option<String>);
        if let Some(f) = opt("--file") {
            let path = std::path::absolute(f).unwrap_or_else(|_| PathBuf::from(f));
            if !path.is_file() {
                return err(format!("{f} is not a file"));
            }
            page = fixture_id(&path, &ctx.root)?;
            kind = "fixture";
            target = path.to_string_lossy().into_owned();
            is_file = true;
            sha = Some(file_content_sha(&path).map_err(|e| LedgerError(format!("cannot read {f}: {e}")))?);
        } else if let Some(u) = opt("--url") {
            page = public_id(&Value::Str(u.to_string()))?;
            kind = "public";
            target = u.to_string();
            is_file = false;
            sha = None;
        } else {
            let u = opt("--private").unwrap_or_default();
            page = private_id(ctx.env, &Value::Str(u.to_string()))?;
            kind = "private";
            target = u.to_string();
            is_file = false;
            sha = None;
        }
        // Refuse BEFORE the browser runs when the page is already seen, planted, or malformed (a url or private page's hash is not known
        // until it has been rendered, so a stand-in that matches nothing is used here and the real hash is checked at append).
        let data = load(ctx, &ctx.ledger)?;
        let mut pages = match data.get("pages") {
            Some(Value::List(l)) => l.clone(),
            _ => Vec::new(),
        };
        let now = (ctx.now)();
        let stamp = utc_stamp(now);
        let s = |x: &str| Value::Str(x.to_string());
        pages.push(Value::dict(vec![
            ("check".into(), s(&name)),
            ("page".into(), s(&page)),
            ("kind".into(), s(kind)),
            ("content_sha256".into(), s(&sha.clone().unwrap_or_else(|| sha256_hex(b"pending")))),
            ("label".into(), s(label)),
            ("label_source".into(), s(label_source)),
            ("observed".into(), s("pass")),
            ("fired".into(), Value::Bool(false)),
            ("result".into(), s(if LABELS.contains(&label) { derive_result(label, false) } else { "pass" })),
            ("date".into(), s(&stamp[..10])),
            ("iris".into(), s("pending")),
            ("run_at".into(), s(&stamp)),
            ("run_sha256".into(), s(&"1".repeat(64))),
        ]));
        validate(ctx, &Value::Dict(vec![("version".into(), Value::Int(SCHEMA_VERSION)), ("pages".into(), Value::List(pages))]))?;
        if !is_file {
            if let Some(body) = verifier.fetch_raw(&target) {
                let hashes = planted_seen(ctx).1;
                if hashes.contains(&sha256_hex(&body)) || hashes.contains(&content_sha(&String::from_utf8_lossy(&body))) {
                    return err(format!("{target} serves one of the planted fixtures: that page is what the check was built on, not an unseen page"));
                }
            }
        }
        let (result, dom) = verifier.verify(&name, &target, is_file)?;
        if sha.is_none() {
            let Some(dom) = dom.filter(|d| !d.trim_matches(|c: char| pystr::is_space(c)).is_empty()) else {
                return err("iris could not read the rendered page back after the run, so there is no content to hash and nothing is recorded");
            };
            let mut h = content_sha(&dom);
            if kind == "private" {
                h = private_content_sha(ctx.env, &h)?;
            }
            sha = Some(h);
        }
        let entry = build_entry(&name, &page, kind, sha.as_deref().unwrap_or(""), label, label_source, &result, chk.fail_verdict, now, &iris_version())?;
        if !dry {
            append(ctx, &entry)?;
        }
        Ok((entry, Vec::new()))
    };
    match run() {
        Err(e) => refused(e),
        Ok((entry, _)) => Out { stdout: format!("{}\n", json::dumps_indent2(&entry)), stderr: if dry { "(dry run: nothing written)\n".to_string() } else { String::new() }, code: 0 },
    }
}

/// `main`: `iris graduation status|record`.
pub fn main(ctx: &Ctx<'_>, args: &[String], verifier: &mut dyn Verifier) -> Out {
    match args.first().map(String::as_str) {
        None => Out { stdout: String::new(), stderr: format!("{USAGE}\n"), code: 2 },
        Some("-h" | "--help" | "help") => Out { stdout: format!("{USAGE}\n"), stderr: String::new(), code: 0 },
        Some("status") => cmd_status(ctx, &args[1..]),
        Some("record") => cmd_record(ctx, &args[1..], verifier),
        Some(_) => Out { stdout: String::new(), stderr: format!("{USAGE}\n"), code: 2 },
    }
}

/// Is `p` the ledger path a conformance build may be told to use? (a name, never a pattern)
#[must_use]
pub fn is_ledger_name(p: &OsStr) -> bool {
    !p.is_empty()
}
