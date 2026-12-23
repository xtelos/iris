//! `sandboxes.json` (P6-23): where a box declares a SANDBOX COPY of a shipped REMOTE profile (`<remote>@p5`), read and judged as
//! `iris/profiles.py` reads it. A sandbox is reached through a loopback port forward and its certificate is pinned by key, so every
//! field is refused by name unless it is safe to dial and trust: a connect address that is a canonical loopback literal, a port of its
//! own, a base that is a shipped remote profile, a canonical SPKI digest and an existing absolute CA file. A file that exists and
//! cannot be read as a JSON object RAISES (the person who wrote it meant it): quietly resolving something else is how a verdict
//! about the wrong host gets shipped.
//!
//! Reading only. Nothing here writes the file, and the `profiles` verb that calls it reads it once per run.
//!
//! **A base is a shipped REMOTE profile or a guarded REMOTE profile file** (2026-12-18): `base_named` answers the profile a name resolves to, a valid file of the
//! box's `profiles/` directory (beside this file) before the shipped table, and every check below runs unchanged on either. A LOCAL profile, shipped or a file, is
//! refused as a base by name (iris runs and stops a local app by pid). A remote file that failed the guard is not a profile, so it is no base.

use std::path::Path;

use iris_session::listing::{base_named, Base};
use iris_session::pyprint;
use iris_verdict::Value;

use crate::pyjson::{self, LoadError};
use crate::pyrepr::{plen, repr_or_big, str_repr};
use crate::unicode::{cps_of, string_of};

/// A `SandboxError`'s sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxError(pub String);

type R<T> = Result<T, SandboxError>;

fn refuse<T>(text: String) -> R<T> {
    Err(SandboxError(text))
}

const FIELDS: &[&str] = &["base", "port", "connect", "ca_file", "spki"];

/// One declared sandbox, already validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sandbox {
    pub name: String,
    pub base: String,
    pub port: i64,
    /// The canonical loopback literal the TCP connect goes to (`connect`, default `127.0.0.1`).
    pub connect: String,
    /// The absolute path of the one certificate file an `https` handshake of the preflight trusts.
    pub ca_file: String,
    /// The canonical base64 of the SHA-256 of the pinned certificate's SubjectPublicKeyInfo: the one key Chrome is told to accept.
    pub spki: String,
    /// The host the base profile serves (the app and its certificate expect the NAME, so a copy keeps it) and its scheme: carried here so a run that holds a sandbox
    /// needs no second lookup, which for a base that is a profile FILE would be another read of the box's directory.
    pub base_host: String,
    pub base_scheme: String,
}

/// `SANDBOX_NAME.match(name)`: `[A-Za-z0-9][A-Za-z0-9_-]{0,31}\Z`.
#[must_use]
pub fn name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 32 && b[0].is_ascii_alphanumeric() && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

/// `_q(value, limit)`: a value quoted for an error, escaped and bounded.
fn q(value: &Value, limit: usize) -> String {
    let shown = match value {
        Value::Str(s) => s.clone(),
        other => repr_or_big(other),
    };
    str_repr(pyprint::printable(&shown, Some(limit)).as_str())
}

fn qs(value: &str, limit: usize) -> String {
    q(&Value::Str(value.to_string()), limit)
}

/// `_qp(path)`: a filesystem path quoted for an error, escaped and bounded from the MIDDLE (the file name survives).
fn qp(path: &str) -> String {
    let out = pyprint::printable(path, None).into_string();
    let n = plen(&out);
    let shown = if n > 160 {
        let cps = cps_of(&out);
        format!("{}...(+{} chars)...{}", string_of(&cps[..80]), n - 160, string_of(&cps[cps.len() - 80..]))
    } else {
        out
    };
    str_repr(&shown)
}

fn strerror(n: i32) -> String {
    // SAFETY: `strerror` returns a NUL-terminated string valid until the next call on this thread; copied at once.
    unsafe {
        let p = libc::strerror(n);
        if p.is_null() { String::new() } else { std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned() }
    }
}

/// The Python exception class an `open()` failure raises.
fn os_class(n: i32) -> &'static str {
    match n {
        libc::ENOENT => "FileNotFoundError",
        libc::EACCES | libc::EPERM => "PermissionError",
        libc::ENOTDIR => "NotADirectoryError",
        libc::EISDIR => "IsADirectoryError",
        libc::EEXIST => "FileExistsError",
        _ => "OSError",
    }
}

/// `profiles._read_sandboxes()`: the declared table, or `Ok(None)` when the file does not exist.
pub fn read(path: &str) -> R<Option<Value>> {
    let unreadable = |class: &str, text: &str| -> SandboxError {
        let shown = {
            let quoted = q(&Value::Str(text.to_string()), 80);
            quoted[1..quoted.len() - 1].to_string()
        };
        SandboxError(format!("{} cannot be read as JSON ({class}: {shown}); iris will not guess a sandbox", qp(path)))
    };
    let body = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            let n = e.raw_os_error().unwrap_or(0);
            if n == libc::ENOENT {
                return Ok(None);
            }
            return Err(unreadable(os_class(n), &format!("[Errno {n}] {}: {}", strerror(n), str_repr(path))));
        }
    };
    let table = match pyjson::loads_text(&body) {
        Ok(v) => v,
        Err(LoadError::Message(m)) => {
            let class = if m.starts_with("'utf-8' codec") {
                "UnicodeDecodeError"
            } else if m.starts_with("Exceeds the limit") {
                "ValueError"
            } else {
                "JSONDecodeError"
            };
            return Err(unreadable(class, &m));
        }
        // a RecursionError is no `ValueError`: the frozen Python lets it escape as a traceback. A refusal is the safe direction.
        Err(LoadError::Recursion) => return Err(unreadable("RecursionError", "maximum recursion depth exceeded")),
    };
    if !matches!(table, Value::Dict(_)) {
        return refuse(format!("{} must be a JSON object of {{sandbox: {{...}}}}", qp(path)));
    }
    Ok(Some(table))
}

/// `loopback_literal(value)`: the value when it is a CANONICAL loopback IP literal (127.0.0.0/8 or `::1`).
fn loopback_literal(value: &Value) -> bool {
    let Value::Str(s) = value else { return false };
    if s == "::1" {
        return true;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 || parts[0] != "127" {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty() && p.len() <= 3 && p.bytes().all(|c| c.is_ascii_digit()) && (p.len() == 1 || !p.starts_with('0')) && p.parse::<u16>().is_ok_and(|n| n <= 255)
    })
}

/// `_spki_literal(value)`: the canonical base64 of 32 bytes (a SHA-256 digest).
fn spki_literal(value: &Value) -> bool {
    let Value::Str(s) = value else { return false };
    let b = s.as_bytes();
    if b.len() != 44 || b[43] != b'=' {
        return false;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    if !b[..43].iter().all(|&c| val(c).is_some()) {
        return false;
    }
    // canonical: the last data character carries two zero padding bits
    val(b[42]).is_some_and(|v| v & 0b11 == 0)
}

/// `check_sandbox(sbx, base)`: refuse unless every field is safe to dial and trust.
fn check(name: &str, entry: &Value, base: &Base) -> R<Sandbox> {
    let where_ = format!("sandbox {}", qs(name, 32));
    if !name_ok(name) {
        return refuse(format!("{where_}: the name must be a plain token (letters, digits, - and _)"));
    }
    let connect = entry.get("connect").cloned().unwrap_or_else(|| Value::Str("127.0.0.1".to_string()));
    if !loopback_literal(&connect) {
        return refuse(format!(
            "{where_}: connect must be a loopback IP literal (127.0.0.0/8 or ::1), got {}. A sandbox is reached through a loopback port forward and can never be pointed at another machine",
            q(&connect, 60)
        ));
    }
    let port = entry.get("port").cloned().unwrap_or(Value::Null);
    let port_n = match &port {
        Value::Int(n) if (1..65536).contains(n) => *n,
        _ => return refuse(format!("{where_}: port must be an integer from 1 to 65535, got {}", q(&port, 60))),
    };
    if port_n == base.port {
        return refuse(format!(
            "{where_}: port {port_n} is the shipped {} port, which is the real origin; a sandbox needs a port of its own",
            qs(&base.name, 60)
        ));
    }
    let spki = entry.get("spki").cloned().unwrap_or(Value::Null);
    if !spki_literal(&spki) {
        return refuse(format!(
            "{where_}: spki is required, the canonical base64 of the 32-byte SHA-256 of the certificate's SubjectPublicKeyInfo, got {}",
            q(&spki, 60)
        ));
    }
    let ca = entry.get("ca_file").cloned().unwrap_or(Value::Null);
    let ca_ok = matches!(&ca, Value::Str(p) if p.starts_with('/') && Path::new(p).is_file());
    if !ca_ok {
        let shown = match &ca {
            Value::Str(p) => qp(p),
            other => qp(&repr_or_big(other)),
        };
        return refuse(format!("{where_}: ca_file is required, an absolute path to an existing certificate file, got {shown}"));
    }
    let (Value::Str(connect), Value::Str(spki), Value::Str(ca_file)) = (&connect, &spki, &ca) else { unreachable!("the connect, spki and ca_file were checked strings") };
    Ok(Sandbox {
        name: name.to_string(),
        base: base.name.clone(),
        port: port_n,
        connect: connect.clone(),
        ca_file: ca_file.clone(),
        spki: spki.clone(),
        base_host: base.host.clone(),
        base_scheme: base.scheme.clone(),
    })
}

/// `_build(path, sbx_name, entry, base)`: one declared entry as a validated sandbox, or the refusal.
pub fn build(path: &str, sbx_name: &str, entry: &Value, base: &Base) -> R<Sandbox> {
    let where_ = format!("{}: sandbox {}", qp(path), qs(sbx_name, 32));
    if !name_ok(sbx_name) {
        return refuse(format!("{where_}: the name must be a plain token (letters, digits, - and _)"));
    }
    let Value::Dict(_) = entry else { return refuse(format!("{where_} must be an object")) };
    for field in FIELDS {
        if entry.get(field).is_none() && *field != "connect" {
            return refuse(format!("{where_} is missing required field {}", str_repr(field)));
        }
    }
    let declared = entry.get("base").cloned().unwrap_or(Value::Null);
    if declared != Value::Str(base.name.clone()) {
        return refuse(format!("{where_} declares base {}, not {}", q(&declared, 60), qs(&base.name, 60)));
    }
    check(sbx_name, entry, base)
}

/// `_declared(table)`: the declared names, for a sentence.
fn declared(table: &Value) -> String {
    let Value::Dict(items) = table else { return "none".to_string() };
    let mut names: Vec<&String> = items.iter().map(|(k, _)| k).collect();
    names.sort_by_key(|k| pyprint::sort_key(k));
    let shown: Vec<String> = names.iter().take(20).map(|k| qs(k, 32)).collect();
    if shown.is_empty() { "none".to_string() } else { shown.join(", ") }
}

/// `sandbox_names()`: `<base>@<name>` for every declared sandbox that validates, sorted. Never fails: a broken file lists nothing here
/// and is refused, with a reason, where the name is resolved.
#[must_use]
pub fn names(path: &str) -> Vec<(String, Sandbox)> {
    let Ok(Some(Value::Dict(items))) = read(path) else { return Vec::new() };
    let mut out: Vec<(String, Sandbox)> = Vec::new();
    for (sbx_name, entry) in &items {
        let base_name = match entry.get("base") {
            Some(Value::Str(b)) => Some(b.as_str()),
            _ => None,
        };
        let Some(base) = base_name.and_then(|b| base_named(b, path)) else { continue };
        if !base.is_remote() {
            continue;
        }
        if let Ok(sbx) = build("", sbx_name, entry, &base) {
            out.push((format!("{}@{sbx_name}", base.name), sbx));
        }
    }
    out.sort_by_key(|(n, _)| pyprint::sort_key(n));
    out
}

/// What resolving a `<base>@<sandbox>` name comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolved {
    /// The name is not a sandbox spelling, or its base is no shipped profile: an ordinary unknown repo.
    NotASandbox,
    Found(Sandbox),
}

/// `profiles.get("<base>@<sandbox>")` for a name with an `@`.
pub fn resolve(name: &str, path: &str) -> R<Resolved> {
    let (base_name, _, sbx_name) = match name.split_once('@') {
        Some((b, s)) => (b, "@", s),
        None => return Ok(Resolved::NotASandbox),
    };
    let Some(base) = base_named(base_name, path) else { return Ok(Resolved::NotASandbox) };
    if !base.is_remote() {
        let what = if base.shipped { "a shipped REMOTE profile" } else { "a REMOTE profile (a shipped one, or a guarded profile file)" };
        return refuse(format!(
            "sandbox copies derive only from {what}, and {} is local: iris runs and stops a local app by pid, so a copy of one would reach teardown",
            qs(&base.name, 60)
        ));
    }
    let Some(table) = read(path)? else {
        return refuse(format!("no sandboxes are declared ({} does not exist), so {} cannot resolve", qp(path), qs(name, 60)));
    };
    let entry = if name_ok(sbx_name) { table.get(sbx_name) } else { None };
    let Some(entry) = entry else {
        return refuse(format!(
            "{} names sandbox {}, which {} does not declare (declared: {})",
            qs(name, 60),
            qs(sbx_name, 60),
            qp(path),
            declared(&table)
        ));
    };
    build(path, sbx_name, entry, &base).map(Resolved::Found)
}

/// `profiles._q(value, limit)` for a text, public so the run-level refusals (`sandbox_for_url`, `require_origin`, `sandbox_args`) quote as the Python does.
#[must_use]
pub fn quoted(value: &str, limit: usize) -> String {
    qs(value, limit)
}

/// The sentence `sandbox_for_url` raises when this RUN resolved a sandbox and `url` is another origin of the remote host.
#[must_use]
pub fn other_origin_error(run: &Sandbox, run_host: &str, url: &str) -> SandboxError {
    SandboxError(format!(
        "this run resolved {}, which serves {}:{}, and {} is another origin of that host; a sandbox run never goes anywhere else on it, the real remote host included",
        qs(&format!("{}@{}", run.base, run.name), 40),
        qs(run_host, 60),
        run.port,
        qs(url, 120)
    ))
}

/// The `profiles.sandbox_for_url` claim of a URL on the remote host whose port is not the shipped profile's: exactly one declared, valid entry of `path` that names
/// this `port` and `base`, or the refusal (no file, no entry, two entries, an invalid entry, a port that cannot be read). FAILS CLOSED: a URL that no entry
/// claims is never handed to the plain path, which would resolve the real remote host in real DNS.
///
/// # Errors
/// The `SandboxError` sentence the Python raises.
pub fn claim(url: &str, host: &str, port: Option<i64>, base: &Base, path: &str) -> R<Sandbox> {
    let shown_port = port.map_or_else(|| "unparseable".to_string(), |p| p.to_string());
    let why = format!(
        "{} is on the remote host ({}) and port {} is not the shipped {} port ({}), so it is a sandbox origin, and ",
        qs(url, 120),
        qs(host, 60),
        shown_port,
        qs(&base.name, 40),
        base.port
    );
    let Some(port) = port else { return refuse(format!("{why}a URL whose port cannot be read is refused rather than dialled")) };
    let Some(table) = read(path)? else {
        return refuse(format!("{why}no sandboxes are declared ({} does not exist). Refused rather than dialled: the real remote host would answer", qp(path)));
    };
    let Value::Dict(items) = &table else { return refuse(format!("{why}no sandboxes are declared")) };
    let hits: Vec<(&String, &Value)> = items
        .iter()
        .filter(|(_, e)| {
            matches!(e, Value::Dict(_))
                && match e.get("port") {
                    Some(Value::Int(p)) => *p == port,
                    Some(Value::Float(f)) => *f == port as f64,
                    _ => false,
                }
                && e.get("base") == Some(&Value::Str(base.name.clone()))
        })
        .map(|(k, e)| (k, e))
        .collect();
    if hits.is_empty() {
        return refuse(format!("{why}no entry in {} claims it (declared: {}). Refused rather than dialled: the real remote host would answer", qp(path), declared(&table)));
    }
    if hits.len() > 1 {
        return refuse(format!("{}: {} sandboxes claim port {port}, so which one this URL means is ambiguous", qp(path), hits.len()));
    }
    let (name, entry) = hits[0];
    build(path, name, entry, base)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    /// A private configuration directory: `iris/profiles/` (0700) and `iris/sandboxes.json`, with a CA file the sandboxes name.
    struct Cfg(std::path::PathBuf);

    impl Cfg {
        fn new(tag: &str) -> Cfg {
            let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
            let root = std::env::temp_dir().join(format!("iris-sbx-{tag}-{}-{n:08x}", std::process::id()));
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root.join("iris/profiles")).unwrap();
            std::fs::write(root.join("ca.pem"), "x").unwrap();
            Cfg(root)
        }

        fn profile(&self, name: &str, body: &str) {
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(self.0.join("iris/profiles").join(format!("{name}.json"))).unwrap();
            std::io::Write::write_all(&mut f, body.as_bytes()).unwrap();
        }

        fn sandboxes(&self, body: &str) -> String {
            let path = self.0.join("iris/sandboxes.json");
            std::fs::write(&path, body.replace("CA", &self.0.join("ca.pem").to_string_lossy())).unwrap();
            path.to_string_lossy().into_owned()
        }
    }

    impl Drop for Cfg {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const SPKI: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const REMOTE: &str = r#"{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/app/"], "scheme": "https", "host": "remote-demo.example.test", "remote": true}"#;
    const LOCAL: &str = r#"{"format": 2, "name": "demo", "port": 5173, "routes": ["/"], "start": "npx vite --port 5173 --strictPort"}"#;

    fn entry(base: &str, port: i64) -> String {
        format!(r#"{{"p5": {{"base": "{base}", "port": {port}, "spki": "{SPKI}", "ca_file": "CA"}}}}"#)
    }

    #[test]
    fn a_guarded_remote_profile_file_is_a_base_and_every_sandbox_check_still_runs() {
        let c = Cfg::new("remote");
        c.profile("remote-demo", REMOTE);
        let file = c.sandboxes(&entry("remote-demo", 18443));
        let Ok(Resolved::Found(sbx)) = resolve("remote-demo@p5", &file) else { panic!("{:?}", resolve("remote-demo@p5", &file)) };
        assert_eq!((sbx.base.as_str(), sbx.base_host.as_str(), sbx.base_scheme.as_str(), sbx.port), ("remote-demo", "remote-demo.example.test", "https", 18443));
        assert_eq!(names(&file).iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), vec!["remote-demo@p5"]);
        // the port of the real origin is refused, as for a shipped base
        let same = c.0.join("iris/sandboxes.json");
        std::fs::write(&same, entry("remote-demo", 443).replace("CA", &c.0.join("ca.pem").to_string_lossy())).unwrap();
        let e = resolve("remote-demo@p5", &same.to_string_lossy()).unwrap_err();
        assert!(e.0.contains("port 443 is the shipped 'remote-demo' port, which is the real origin"), "{}", e.0);
        // a connect that is not a loopback literal, a missing spki and a missing ca_file are refused as ever
        std::fs::write(&same, r#"{"p5": {"base": "remote-demo", "port": 18443, "connect": "10.0.0.5", "spki": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "ca_file": "/nonexistent/ca.pem"}}"#).unwrap();
        assert!(resolve("remote-demo@p5", &same.to_string_lossy()).unwrap_err().0.contains("connect must be a loopback IP literal"));
        std::fs::write(&same, r#"{"p5": {"base": "remote-demo", "port": 18443, "ca_file": "/nonexistent/ca.pem"}}"#).unwrap();
        assert!(resolve("remote-demo@p5", &same.to_string_lossy()).unwrap_err().0.contains("is missing required field 'spki'"));
        // and the entry has to name THIS base
        let other = c.sandboxes(&entry("other-demo", 18443));
        assert!(resolve("remote-demo@p5", &other).unwrap_err().0.contains("declares base 'other-demo', not 'remote-demo'"));
    }

    #[test]
    fn a_local_profile_file_is_refused_as_a_base() {
        let c = Cfg::new("local");
        c.profile("demo", LOCAL);
        let file = c.sandboxes(&entry("demo", 18443));
        let e = resolve("demo@p5", &file).unwrap_err();
        assert!(e.0.contains("sandbox copies derive only from a REMOTE profile") && e.0.contains("'demo' is local"), "{}", e.0);
        assert!(names(&file).is_empty());
    }

    #[test]
    fn a_remote_file_that_fails_the_guard_is_no_base_at_all() {
        let c = Cfg::new("guard");
        c.profile("remote-demo", REMOTE);
        std::fs::set_permissions(c.0.join("iris/profiles"), std::fs::Permissions::from_mode(0o770)).unwrap();
        let file = c.sandboxes(&entry("remote-demo", 18443));
        assert_eq!(resolve("remote-demo@p5", &file), Ok(Resolved::NotASandbox));
        assert!(names(&file).is_empty());
    }

    #[test]
    fn a_url_claim_names_a_file_base_by_its_own_port() {
        let c = Cfg::new("claim");
        c.profile("remote-demo", REMOTE);
        let file = c.sandboxes(&entry("remote-demo", 18443));
        let base = iris_session::listing::base_named("remote-demo", &file).expect("a guarded remote file is a base");
        let sbx = claim("https://remote-demo.example.test:18443/app/", "remote-demo.example.test", Some(18443), &base, &file).expect("one entry claims the port");
        assert_eq!((sbx.name.as_str(), sbx.base.as_str()), ("p5", "remote-demo"));
        let e = claim("https://remote-demo.example.test:9999/app/", "remote-demo.example.test", Some(9999), &base, &file).unwrap_err();
        assert!(e.0.contains("no entry in") && e.0.contains("claims it"), "{}", e.0);
    }
}
