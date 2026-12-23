//! `preflight.check`: is the target actually answering? One HTTP GET of the path, a short timeout, and a result that never raises:
//! absence is a reported state. Measured 2026-07-16 for the Python: pointing the browser at an unreachable URL blind hangs for 20 s with
//! no PNG and no useful stderr, so iris asks first and turns it into "nothing listening on :5173" in about a second.
//!
//! The REASON TEXTS are the frozen Python's own, class name and message and all (`nothing listening on :1 (ConnectionRefusedError: [Errno
//! 111] Connection refused)`), because they are the `reason` of an `unreachable` verdict and the comparator holds them exact. What is
//! reproduced: a refused, reset or timed-out connection, a name that does not resolve, an answer that is not HTTP, a closed connection
//! with no answer, and a host or path `http.client` refuses.
//!
//! `https` (P8-32): the handshake and the certificate verdict are [`crate::tls`], whose words are OpenSSL's as the Python's `ssl` prints them
//! (`TLS handshake failed on :443 (SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate
//! (_ssl.c:1007)). The port is answering; ...`). The trust is `ssl.create_default_context()`'s (the system store, `SSL_CERT_FILE` and `SSL_CERT_DIR`
//! as OpenSSL reads them); [`check_sandbox`] is the pinned form a sandbox copy of a remote profile uses (only the declared `ca_file` is trusted, and
//! the TCP connect goes to the declared loopback address while the host name is kept for SNI and the name check).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

use iris_session::chromeurl;
use iris_verdict::pystr;
use iris_verdict::userinfo;
use iris_verdict::Value;

use crate::pyurl::{self, ValueError};
use crate::tls::store::Store;
use crate::tls::{self, Conn};

/// `preflight.check`'s default timeout: every connect, send and receive may take this long.
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// The result of one preflight, in the key order of the Python's dict.
#[derive(Clone, Debug, PartialEq)]
pub struct Preflight {
    pub ok: bool,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub host: Option<String>,
    pub port: Option<u32>,
    /// `via`: the wrapper scheme (`view-source`) whose payload was probed.
    pub via: Option<String>,
    /// `skipped_for_scheme`: the scheme with no server to ask.
    pub skipped_for_scheme: Option<String>,
}

impl Preflight {
    /// The dict `ritual` carries as `preflight`.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut d = vec![
            ("ok".to_string(), Value::Bool(self.ok)),
            ("status".to_string(), self.status.map_or(Value::Null, |s| Value::Int(i64::from(s)))),
            ("reason".to_string(), self.reason.clone().map_or(Value::Null, Value::Str)),
            ("host".to_string(), self.host.clone().map_or(Value::Null, Value::Str)),
            ("port".to_string(), self.port.map_or(Value::Null, |p| Value::Int(i64::from(p)))),
        ];
        if let Some(v) = &self.via {
            d.push(("via".to_string(), Value::Str(v.clone())));
        }
        if let Some(s) = &self.skipped_for_scheme {
            d.push(("skipped_for_scheme".to_string(), Value::Str(s.clone())));
        }
        Value::Dict(d)
    }

    fn base(host: Option<String>, port: Option<u32>) -> Preflight {
        Preflight { ok: false, status: None, reason: None, host, port, via: None, skipped_for_scheme: None }
    }
}

/// What the probe's one failure was, as Python would print it: `Class: message`, and which sentence the preflight puts it in.
enum Failure {
    /// Any failure that says nothing about the server answering: `nothing listening on :N (text)`.
    Plain(String),
    /// `socket.gaierror`: `<host> did not resolve (text)`.
    Gai(String),
    /// An `ssl.SSLError`: the port is answering, the scheme or the certificate is the problem.
    Tls(String),
    /// `profiles.SandboxError`: `sandbox refused: <text>`.
    Sandbox(String),
}

impl From<tls::Fail> for Failure {
    fn from(f: tls::Fail) -> Failure {
        if f.ssl { Failure::Tls(f.text) } else { Failure::Plain(f.text) }
    }
}

fn py_oserror_name(errno: i32) -> &'static str {
    match errno {
        libc::ENOENT => "FileNotFoundError",
        libc::EACCES | libc::EPERM => "PermissionError",
        libc::ECONNREFUSED => "ConnectionRefusedError",
        libc::ECONNRESET => "ConnectionResetError",
        libc::ECONNABORTED => "ConnectionAbortedError",
        libc::EPIPE | libc::ESHUTDOWN => "BrokenPipeError",
        libc::ETIMEDOUT => "TimeoutError",
        libc::EINTR => "InterruptedError",
        libc::EAGAIN => "BlockingIOError",
        _ => "OSError",
    }
}

fn strerror(n: i32) -> String {
    // SAFETY: `strerror` returns a NUL-terminated string valid until the next call on this thread; it is copied at once.
    unsafe {
        let p = libc::strerror(n);
        if p.is_null() { String::new() } else { std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned() }
    }
}

fn io_failure(e: &std::io::Error) -> Failure {
    use std::io::ErrorKind::{TimedOut, WouldBlock};
    if matches!(e.kind(), TimedOut | WouldBlock) && e.raw_os_error().is_none_or(|n| n == libc::EAGAIN || n == libc::ETIMEDOUT) {
        return Failure::Plain("TimeoutError: timed out".to_string());
    }
    match e.raw_os_error() {
        Some(n) => Failure::Plain(format!("{}: [Errno {n}] {}", py_oserror_name(n), strerror(n))),
        None => Failure::Plain(format!("OSError: {e}")),
    }
}

/// What `socket.getaddrinfo` says when it fails, as `socket.gaierror` prints it: `[Errno -2] Name or service not known`.
fn gaierror_text(e: &std::io::Error) -> String {
    let said = e.to_string();
    let message = said.rsplit(": ").next().unwrap_or(&said);
    let code = match message {
        "Name or service not known" => -2,
        "Temporary failure in name resolution" => -3,
        "Non-recoverable failure in name resolution" => -4,
        "No address associated with hostname" => -5,
        "Servname not supported for ai_socktype" => -8,
        _ => -2,
    };
    format!("[Errno {code}] {message}")
}

fn contains_disallowed(s: &str) -> Option<char> {
    s.chars().find(|c| u32::from(*c) <= 0x20 || *c == '\u{7f}')
}

/// `http.client`'s `_validate_host` / `_validate_path` message.
fn invalid_url(what: &str, found: char) -> Failure {
    Failure::Plain(format!("InvalidURL: URL can't contain control characters. {} (found at least {})", pystr::str_repr(what), pystr::str_repr(&found.to_string())))
}

/// The `UnicodeEncodeError` text of `'GET <path> HTTP/1.1'.encode('ascii')`, for the first run of non-ASCII characters.
fn ascii_failure(line: &str) -> Option<Failure> {
    let chars: Vec<char> = line.chars().collect();
    let start = chars.iter().position(|c| !c.is_ascii())?;
    let mut end = start;
    while end < chars.len() && !chars[end].is_ascii() {
        end += 1;
    }
    // CPython escapes the character in the message with its own `\xNN`, `\uNNNN` or `\UNNNNNNNN` (never printed raw)
    let shown = |c: char| -> String {
        let n = u32::from(c);
        if n <= 0xff { format!("'\\x{n:02x}'") } else if n <= 0xffff { format!("'\\u{n:04x}'") } else { format!("'\\U{n:08x}'") }
    };
    let what = if end == start + 1 { format!("character {} in position {start}", shown(chars[start])) } else { format!("characters in position {start}-{}", end - 1) };
    Some(Failure::Plain(format!("UnicodeEncodeError: 'ascii' codec can't encode {what}: ordinal not in range(128)")))
}

/// Where one probe dials and what it trusts. `connect` is the address the TCP connect goes to when it is not the one the host name resolves to (a
/// sandbox copy's loopback forward); `ca_file` (with the sandbox's name) is the one file an `https` probe trusts, or None for the system's store.
struct Plan<'a> {
    connect: Option<IpAddr>,
    ca_file: Option<(&'a Path, &'a str)>,
    /// A sandbox resolution that REFUSED this URL: nothing is dialled and the reason says so (`sandbox refused: ...`).
    refused: Option<&'a str>,
}

fn io_fail(e: &std::io::Error) -> tls::Fail {
    match io_failure(e) {
        Failure::Plain(text) => tls::Fail { ssl: false, text },
        _ => unreachable!("io_failure only says Plain"),
    }
}

/// `socket.create_connection((host, port), timeout)`: every address the name resolves to in turn, the last error reported. With `connect` the host name
/// is never handed to a resolver and the one address is dialled.
fn dial(host: &str, port: u32, timeout: Duration, connect: Option<IpAddr>) -> Result<TcpStream, Failure> {
    let addrs: Vec<SocketAddr> = match connect {
        Some(ip) => vec![SocketAddr::new(ip, port as u16)],
        None => match (host, port as u16).to_socket_addrs() {
            Ok(a) => a.collect(),
            Err(e) => return Err(Failure::Gai(format!("gaierror: {}", gaierror_text(&e)))),
        },
    };
    let mut last: Option<std::io::Error> = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.as_ref().map_or_else(|| Failure::Plain("OSError: getaddrinfo returns an empty list".to_string()), io_failure))
}

/// One HTTP/1.1 GET and the status line of its answer. `Ok(status)` or the Python-spelt failure.
fn get_status(host: &str, port: u32, path: &str, default_port: u32, timeout: Duration, https: bool, plan: &Plan<'_>) -> Result<u16, Failure> {
    if let Some(bad) = contains_disallowed(host) {
        return Err(invalid_url(host, bad));
    }
    let target = if path.is_empty() { "/" } else { path };
    if let Some(bad) = contains_disallowed(target) {
        return Err(invalid_url(target, bad));
    }
    if let Some(f) = ascii_failure(&format!("GET {target} HTTP/1.1")) {
        return Err(f);
    }
    // a pinned context is built BEFORE any socket opens, as `_sandbox_connection` builds it: a file OpenSSL cannot use is a refusal, nothing is dialled
    let store = match (https, plan.ca_file) {
        (true, Some((file, name))) => Some(Store::from_ca_file(file).map_err(|why| Failure::Sandbox(unusable_ca_file(name, file, why.type_name())))?),
        (true, None) => Some(Store::system(&|k| std::env::var_os(k).map(|v| v.to_string_lossy().into_owned()))),
        (false, _) => None,
    };
    let stream = dial(host, port, timeout, plan.connect)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let mut conn = match store {
        Some(store) => tls::handshake(stream, host, store, timeout, &io_fail)?,
        None => Conn::Plain(stream),
    };
    let tls = conn.is_tls();
    let host_header = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    let host_header = if port == default_port { host_header } else { format!("{host_header}:{port}") };
    let request = format!("GET {target} HTTP/1.1\r\nHost: {host_header}\r\nAccept-Encoding: identity\r\n\r\n");
    // `flush` pushes the TLS records out; `write_all` alone only hands the request to the TLS layer
    if let Err(e) = conn.write_all(request.as_bytes()).and_then(|()| conn.flush()) {
        return Err(stream_failure(&e, true, tls));
    }
    // AN OVERALL DEADLINE FOR THE ANSWER (security audit F4): each read was bounded and the answer as a whole was not, so a status line dripped a byte at a
    // time, or an endless run of `100 Continue`, kept the probe for as long as the server liked (and `servers::start` polls this in its 20 s wait). The
    // Python has no such bound either; this one is [`ANSWER_FACTOR`] times the probe's timeout, which no server that answers in a few reads comes near, and a
    // probe that reaches it says what a read that timed out says.
    let deadline = Instant::now() + timeout * ANSWER_FACTOR;
    // a TLS `read` makes as many socket reads as one record needs, so the bound goes on the socket under it too (a record dripped a byte at a time, review round 4)
    conn.bound_answer(deadline, timeout);
    let mut bounded = Bounded { conn: &mut conn, deadline, per_read: timeout };
    read_status(&mut bounded, &|e| stream_failure(e, false, tls))
}

/// How many times the probe's timeout the whole answer may take (the status line and the headers of a `100 Continue` before it).
pub const ANSWER_FACTOR: u32 = 3;

/// A connection read under one deadline: each read is armed with the lesser of the probe's own timeout and what is left, and none starts after it.
struct Bounded<'a> {
    conn: &'a mut Conn,
    deadline: Instant,
    per_read: Duration,
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        self.conn.set_read_timeout(Some(left.min(self.per_read)));
        self.conn.read(buf)
    }
}

/// A read or write error on a connection, in the Python's words: TLS's own where it has them, the errno's otherwise.
fn stream_failure(e: &std::io::Error, write: bool, tls: bool) -> Failure {
    if tls {
        if let Some(f) = tls::stream_failure(e, write) {
            return f.into();
        }
    }
    io_failure(e)
}

/// `profiles.SandboxError` for a `ca_file` OpenSSL cannot use, as `preflight._sandbox_connection` raises it. Only the exception's TYPE is quoted (its text
/// can carry file content); the name and the path are escaped and bounded as `profiles._q` and `_qp` do.
fn unusable_ca_file(name: &str, file: &Path, type_name: &str) -> String {
    let q = |s: &str, limit: usize| pystr::str_repr(iris_verdict::text::printable(s, Some(limit)).as_str());
    let path = iris_verdict::text::printable(&file.to_string_lossy(), None).into_string();
    let chars: Vec<char> = path.chars().collect();
    let path = if chars.len() > 160 {
        let keep = 80;
        format!("{}...(+{} chars)...{}", chars[..keep].iter().collect::<String>(), chars.len() - 2 * keep, chars[chars.len() - keep..].iter().collect::<String>())
    } else {
        path
    };
    format!("sandbox {}: ca_file {} is not a usable certificate file ({type_name}); nothing was dialled", q(name, 32), pystr::str_repr(&path))
}

const MAXLINE: usize = 65536;

/// `HTTPResponse.begin`: the status line (skipping a `100 Continue` and its headers), then the headers up to the blank line.
fn read_status(stream: &mut impl Read, map: &dyn Fn(&std::io::Error) -> Failure) -> Result<u16, Failure> {
    let mut reader = std::io::BufReader::new(stream);
    loop {
        let line = read_line(&mut reader, map)?;
        if line.is_empty() {
            return Err(Failure::Plain("RemoteDisconnected: Remote end closed connection without response".to_string()));
        }
        let text: String = line.iter().map(|b| char::from(*b)).collect();
        // `BadStatusLine(line)` prints the line as it is (only an empty one is quoted)
        let bad = || Failure::Plain(format!("BadStatusLine: {text}"));
        if line.len() > MAXLINE {
            return Err(Failure::Plain("LineTooLong: got more than 65536 bytes when reading status line".to_string()));
        }
        let mut parts = text.split(|c: char| pystr::is_space(c)).filter(|p| !p.is_empty());
        let (Some(version), Some(status)) = (parts.next(), parts.next()) else { return Err(bad()) };
        if !version.starts_with("HTTP/") {
            return Err(bad());
        }
        let Ok(code) = status.parse::<i64>() else { return Err(bad()) };
        if !(100..=999).contains(&code) {
            return Err(bad());
        }
        if code != 100 {
            return Ok(code as u16);
        }
        // a `100 Continue`: skip its headers, then read the real status line
        for _ in 0..=100 {
            let h = read_line(&mut reader, map)?;
            if h == b"\r\n" || h == b"\n" || h.is_empty() {
                break;
            }
        }
    }
}

fn read_line(reader: &mut impl std::io::BufRead, map: &dyn Fn(&std::io::Error) -> Failure) -> Result<Vec<u8>, Failure> {
    let mut out = Vec::new();
    let mut limited = reader.take(MAXLINE as u64 + 1);
    let mut byte = [0u8; 1];
    loop {
        match limited.read(&mut byte) {
            Ok(0) => return Ok(out),
            Ok(_) => {
                out.push(byte[0]);
                if byte[0] == b'\n' {
                    return Ok(out);
                }
            }
            Err(e) => return Err(map(&e)),
        }
    }
}

/// `preflight.check(url, timeout)`. A `ValueError` out of `urlparse` is the Python's own uncaught exception (the caller turns it into the
/// `this run raised ValueError` verdict, as `cli._repeat` does).
pub fn check(url: &str, timeout: Duration) -> Result<Preflight, ValueError> {
    check_with(url, timeout, &Plan { connect: None, ca_file: None, refused: None })
}

/// `preflight.check` for a URL the run's sandbox resolution REFUSED (a remote-host URL no valid entry claims): the same early answers as [`check`] (a `file:` target,
/// no host, a malformed port), then `sandbox refused: <why>` and nothing dialled.
pub fn check_refused(url: &str, timeout: Duration, why: &str) -> Result<Preflight, ValueError> {
    check_with(url, timeout, &Plan { connect: None, ca_file: None, refused: Some(why) })
}

/// What a sandbox copy of a remote profile pins for a probe (`preflight._sandbox_connection`): the loopback address the connect goes to, and the one
/// certificate file the `https` handshake trusts. `name` is the sandbox's name, quoted in the refusal when `ca_file` cannot be used.
///
/// The record is NOT judged here: `profiles.check_sandbox` (the loopback literal, the port, the spki, an existing `ca_file`) is the caller's, and
/// a `Sandbox` that fails it must not reach this function.
pub struct SandboxPin<'a> {
    pub name: &'a str,
    pub connect: IpAddr,
    pub ca_file: &'a Path,
}

/// `preflight.check` for a URL a sandbox copy serves: the host name is kept for SNI, the name check and the `Host` header, the TCP connect goes to
/// `pin.connect`, and an `https` handshake trusts ONLY `pin.ca_file` (the system store is never loaded).
pub fn check_sandbox(url: &str, timeout: Duration, pin: &SandboxPin<'_>) -> Result<Preflight, ValueError> {
    check_with(url, timeout, &Plan { connect: Some(pin.connect), ca_file: Some((pin.ca_file, pin.name)), refused: None })
}

fn check_with(url: &str, timeout: Duration, plan: &Plan<'_>) -> Result<Preflight, ValueError> {
    let target = chromeurl::unwrapped(url);
    let parsed = pyurl::urlparse(&target)?;
    let host = parsed.hostname();
    let port = parsed.port_or_default().ok();
    let mut out = Preflight::base(host.clone(), port);
    if target != url {
        out.via = chromeurl::scheme_of(url);
    }
    if parsed.scheme == "file" {
        out.ok = true;
        out.reason = Some("file:// target, nothing to preflight".to_string());
        out.skipped_for_scheme = Some("file".to_string());
        return Ok(out);
    }
    let Some(host) = host else {
        out.reason = Some(format!("no host in url {}", pystr::str_repr(&userinfo::mask_url(url))));
        return Ok(out);
    };
    let Some(port) = port else {
        out.reason = Some(format!("malformed port in url {}", pystr::str_repr(&userinfo::mask_url(url))));
        return Ok(out);
    };
    let https = parsed.scheme == "https";
    let default_port = if https { 443 } else { 80 };
    // THE SANDBOX LOOKUP IS THE FIRST THING THE TRY BLOCK DOES (before the connection object is even built), so a refusal beats an invalid-host raise
    if let Some(why) = plan.refused {
        out.reason = Some(format!("sandbox refused: {}", iris_verdict::text::printable(why, Some(400)).as_str()));
        return Ok(out);
    }
    match get_status(&host, port, &parsed.path, default_port, timeout, https, plan) {
        Ok(status) => {
            out.status = Some(status);
            out.ok = status < 500;
            if !out.ok {
                out.reason = Some(format!("server on :{port} answered {status}"));
            }
        }
        Err(Failure::Gai(text)) => out.reason = Some(format!("{host} did not resolve ({text})")),
        Err(Failure::Tls(text)) => {
            out.reason = Some(format!("TLS handshake failed on :{port} ({text}). The port is answering; the scheme or the certificate is the problem, not the server's absence."));
        }
        Err(Failure::Sandbox(text)) => out.reason = Some(format!("sandbox refused: {}", iris_verdict::text::printable(&text, Some(400)).as_str())),
        Err(Failure::Plain(text)) => out.reason = Some(format!("nothing listening on :{port} ({text})")),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn serve_once(reply: &'static [u8]) -> u32 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = u32::from(l.local_addr().unwrap().port());
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(reply);
            }
        });
        port
    }

    /// Round 3 (mutation re-run): a read that starts after the answer's overall deadline is refused as a timeout and reads nothing (the byte the server sent is
    /// still waiting afterwards). Reachable in a real probe only in the microseconds between two reads, so the wrapper is held directly.
    #[test]
    fn a_read_after_the_answers_deadline_is_a_timeout_and_reads_nothing() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut peer, _) = l.accept().unwrap();
        peer.write_all(b"X").unwrap();
        let mut conn = Conn::Plain(tcp);
        let past = Instant::now().checked_sub(Duration::from_secs(1)).expect("an instant a second ago");
        let mut bounded = Bounded { conn: &mut conn, deadline: past, per_read: Duration::from_secs(1) };
        let err = bounded.read(&mut [0u8; 4]).expect_err("the deadline has passed");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        let Conn::Plain(tcp) = &conn else { unreachable!() };
        tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut got = [0u8; 4];
        assert_eq!(std::io::Read::read(&mut &*tcp, &mut got).unwrap(), 1, "the byte is still there: the refused read took nothing");
    }

    #[test]
    fn a_status_under_500_is_ok_and_a_500_is_not() {
        let p = serve_once(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        let r = check(&format!("http://127.0.0.1:{p}/x"), TIMEOUT).unwrap();
        assert_eq!((r.ok, r.status, r.reason), (true, Some(404), None));
        let p = serve_once(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
        let r = check(&format!("http://127.0.0.1:{p}/"), TIMEOUT).unwrap();
        assert_eq!((r.ok, r.status, r.reason), (false, Some(503), Some(format!("server on :{p} answered 503"))));
    }

    #[test]
    fn a_refused_connection_names_the_python_class_and_message() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        drop(l);
        let r = check(&format!("http://127.0.0.1:{p}/"), TIMEOUT).unwrap();
        assert_eq!(r.reason.as_deref(), Some(format!("nothing listening on :{p} (ConnectionRefusedError: [Errno 111] Connection refused)").as_str()));
    }

    #[test]
    fn no_host_a_file_target_and_a_wrapper_are_reported_and_never_probed() {
        let r = check("data:text/html,<h1>x</h1>", TIMEOUT).unwrap();
        assert_eq!((r.ok, r.reason.as_deref()), (false, Some("no host in url 'data:text/html,<h1>x</h1>'")));
        let r = check("file:///etc/hostname", TIMEOUT).unwrap();
        assert_eq!((r.ok, r.skipped_for_scheme.as_deref()), (true, Some("file")));
        let r = check("view-source:file:///x", TIMEOUT).unwrap();
        assert_eq!((r.ok, r.via.as_deref()), (true, Some("view-source")));
        assert!(check("http://[::1/", TIMEOUT).is_err());
    }

    #[test]
    fn a_server_that_never_answers_is_a_timeout_inside_the_bound() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        let t = std::time::Instant::now();
        let r = check(&format!("http://127.0.0.1:{p}/"), Duration::from_millis(300)).unwrap();
        assert_eq!(r.reason.as_deref(), Some(format!("nothing listening on :{p} (TimeoutError: timed out)").as_str()));
        assert!(t.elapsed() < Duration::from_secs(2));
        drop(l);
    }
}
