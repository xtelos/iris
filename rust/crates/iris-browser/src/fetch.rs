//! One HTTPS GET, as small as it can be and still be the thing that fetches code to run.
//!
//! No redirect is followed (the pinned URL answers 200 itself, and a redirect is somebody else deciding where the bytes come from),
//! no `Transfer-Encoding` or `Content-Encoding` is accepted (the body is exactly `Content-Length` bytes of the file), a response
//! without a length, or with a length other than the one the pin says, is refused before one body byte is read, and every wait is
//! bounded: connect, each read and write (under TLS too, see `Bounded`), and the whole transfer (name resolution aside, which has no iris-side timeout). Certificates are checked by rustls against the operating system's trust store
//! (`rustls-native-certs`); a store that yields no usable root is a named refusal (`FetchError::Tls`), never a connection with no verification.
//!
//! The body goes to a caller's [`Write`], which is where the hash is computed: this module does not decide what is trustworthy.
//! A plain `http://` URL is accepted only by a [`Net`] built with [`Net::allow_plain_loopback`] and only for a literal loopback
//! address, which is how a test serves an archive from the machine it runs on; the shipped installer never builds one.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Why a download did not happen. Every one is `refused:download-failed` with this as its `cause`.
#[derive(Debug)]
pub enum FetchError {
    /// The URL is not one this fetcher will open.
    Url(String),
    Connect(String),
    Tls(String),
    /// The server answered something other than 200.
    Status(u16),
    /// The server answered a redirect, which is never followed.
    Redirect(u16),
    /// The response is not the plain length-prefixed file this fetcher takes.
    Protocol(String),
    /// The server's length is not the length the pin names.
    Length { got: u64, want: u64 },
    /// A wait ran out.
    Timeout(String),
    /// The connection ended before the body did.
    Short { got: u64, want: u64 },
    /// The receiver of the bytes refused them.
    Sink(io::Error),
}

impl FetchError {
    #[must_use]
    pub fn cause(&self) -> &'static str {
        match self {
            FetchError::Url(_) => "url",
            FetchError::Connect(_) => "connect",
            FetchError::Tls(_) => "tls",
            FetchError::Status(_) => "status",
            FetchError::Redirect(_) => "redirect",
            FetchError::Protocol(_) => "protocol",
            FetchError::Length { .. } => "length",
            FetchError::Timeout(_) => "timeout",
            FetchError::Short { .. } => "short-body",
            FetchError::Sink(_) => "write",
        }
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::Url(m) => write!(f, "the download url is not one iris opens: {m}"),
            FetchError::Connect(m) => write!(f, "could not connect: {m}"),
            FetchError::Tls(m) => write!(f, "the TLS handshake or certificate check failed: {m}"),
            FetchError::Status(s) => write!(f, "the server answered HTTP {s}, not 200"),
            FetchError::Redirect(s) => write!(f, "the server answered a redirect (HTTP {s}), which iris never follows"),
            FetchError::Protocol(m) => write!(f, "the response is not a plain file: {m}"),
            FetchError::Length { got, want } => write!(f, "the server says the file is {got} bytes and the pin says {want}"),
            FetchError::Timeout(m) => write!(f, "timed out: {m}"),
            FetchError::Short { got, want } => write!(f, "the connection ended after {got} of {want} bytes"),
            FetchError::Sink(e) => write!(f, "could not store the download: {e}"),
        }
    }
}

/// Something that can fetch a URL into a writer. The installer is generic over it so a test serves from memory.
pub trait Fetch {
    /// Write the body of `url`, which must be exactly `expected_len` bytes, into `sink`; return the bytes written.
    fn get(&self, url: &str, expected_len: u64, sink: &mut dyn Write) -> Result<u64, FetchError>;
}

/// The real network.
pub struct Net {
    tls: TlsSource,
    plain_loopback: bool,
    connect_timeout: Duration,
    io_timeout: Duration,
    total_timeout: Duration,
}

/// Where the TLS configuration comes from.
enum TlsSource {
    /// The operating system's trust store, read when the first https request is made (so a test that never dials pays nothing).
    Native,
    Fixed(Arc<rustls::ClientConfig>),
}

/// The roots the shipped installer trusts: the operating system's store (`rustls-native-certs`). Integrity does not rest on them (the
/// SHA-256 compiled into iris is what makes a download trustworthy); they carry the transport. A store that yields NO usable root is an
/// error naming that, so a box with no trust store can never end up with a connection that verifies nothing.
pub fn default_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
    if added == 0 {
        let why = loaded.errors.first().map_or_else(|| "the store is empty".to_string(), ToString::to_string);
        return Err(format!(
            "the operating system's trust store yielded no usable root certificate ({why}), so iris will not open an https connection it cannot verify; install the system CA certificates (on Debian or Ubuntu, the ca-certificates package)"
        ));
    }
    Ok(tls_config_with(roots))
}

/// A TLS configuration over exactly `roots` (a test trusts its own CA with this).
#[must_use]
pub fn tls_config_with(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

impl Net {
    /// The shipped fetcher: HTTPS only, the system's roots, 15 s to connect, 30 s between reads, 20 minutes in all.
    #[must_use]
    pub fn new() -> Net {
        Net::from_source(TlsSource::Native)
    }

    #[must_use]
    pub fn with_tls(tls: Arc<rustls::ClientConfig>) -> Net {
        Net::from_source(TlsSource::Fixed(tls))
    }

    fn from_source(tls: TlsSource) -> Net {
        Net {
            tls,
            plain_loopback: false,
            connect_timeout: Duration::from_secs(15),
            io_timeout: Duration::from_secs(30),
            total_timeout: Duration::from_secs(20 * 60),
        }
    }

    /// Accept `http://` for a literal loopback address (127.0.0.1 or [::1]). A test's and a conformance build's door only.
    #[must_use]
    pub fn allow_plain_loopback(mut self) -> Net {
        self.plain_loopback = true;
        self
    }

    #[must_use]
    pub fn timeouts(mut self, connect: Duration, io: Duration, total: Duration) -> Net {
        self.connect_timeout = connect;
        self.io_timeout = io;
        self.total_timeout = total;
        self
    }
}

impl Default for Net {
    fn default() -> Net {
        Net::new()
    }
}

/// A URL this fetcher will open.
#[derive(Debug, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Parse `scheme://host[:port]/path`. No userinfo, no fragment, no space, no control character, path starts with `/`.
pub fn parse_url(url: &str) -> Result<Url, FetchError> {
    let bad = |m: &str| FetchError::Url(m.to_string());
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(bad("only https:// (and, in a test, http://127.0.0.1) is opened"));
    };
    if url.chars().any(|c| c.is_control() || c == ' ' || c == '#' || c == '\\') {
        return Err(bad("a space, control character, backslash or fragment"));
    }
    let slash = rest.find('/').ok_or_else(|| bad("no path"))?;
    let (authority, path) = rest.split_at(slash);
    if authority.is_empty() || authority.contains('@') {
        return Err(bad("an empty host or user information"));
    }
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']').ok_or_else(|| bad("an unclosed IPv6 literal"))?;
        let after = &inner[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return Err(bad("text after an IPv6 literal")),
        };
        (inner[..end].to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|&n| n != 0).ok_or_else(|| bad("a port that is not 1 to 65535"))?,
        None if https => 443,
        None => 80,
    };
    if host.is_empty() {
        return Err(bad("an empty host"));
    }
    Ok(Url { https, host, port, path: path.to_string() })
}

fn is_loopback_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

trait Stream: Read + Write {}

/// A socket whose EVERY read and write is bounded by the time left in the whole transfer (and by the per-read limit, whichever is
/// less). Under TLS this is what makes the deadline real: one `StreamOwned::read` loops over socket reads until a whole record has
/// arrived, and a handshake loops until it is done, so a deadline checked only between those calls could be held open by a peer
/// that sends one byte every few seconds (measured by the security audit: a 2 s limit held for 12 s). The wrapper sits UNDER rustls,
/// so no read or write by the handshake, the record layer or the body can outlast the deadline.
struct Bounded {
    tcp: TcpStream,
    deadline: Instant,
    per_io: Duration,
}

impl Bounded {
    fn arm(&self) -> io::Result<()> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the whole transfer"));
        }
        let limit = left.min(self.per_io).max(Duration::from_millis(1));
        self.tcp.set_read_timeout(Some(limit))?;
        self.tcp.set_write_timeout(Some(limit))
    }
}

impl Read for Bounded {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.tcp.read(buf)
    }
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm()?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}
impl<T: Read + Write> Stream for T {}

fn timed_out(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// Read the response head: up to 16 KiB, ending at the first blank line. Returns the head and any body bytes read past it.
fn read_head(stream: &mut dyn Read, deadline: Instant) -> Result<(String, Vec<u8>), FetchError> {
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..at]).into_owned();
            return Ok((head, buf[at + 4..].to_vec()));
        }
        if buf.len() > 16 * 1024 {
            return Err(FetchError::Protocol("a response head longer than 16 KiB".into()));
        }
        if Instant::now() >= deadline {
            return Err(FetchError::Timeout("the whole transfer".into()));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(FetchError::Protocol("the connection closed before the response head ended".into())),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if timed_out(&e) => return Err(FetchError::Timeout("waiting for the response head".into())),
            Err(e) => return Err(tls_or_connect(&e, "reading the response head")),
        }
    }
}

fn tls_or_connect(e: &io::Error, doing: &str) -> FetchError {
    if timed_out(e) {
        return FetchError::Timeout(format!("{doing}: {e}"));
    }
    if e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>()) {
        FetchError::Tls(format!("{e}"))
    } else {
        FetchError::Connect(format!("{doing}: {e}"))
    }
}

impl Fetch for Net {
    fn get(&self, url: &str, expected_len: u64, sink: &mut dyn Write) -> Result<u64, FetchError> {
        let u = parse_url(url)?;
        if !u.https && !(self.plain_loopback && is_loopback_literal(&u.host)) {
            return Err(FetchError::Url("a plain http:// url is not opened".into()));
        }
        // the trust store is resolved BEFORE anything is dialled: no roots means no connection, not an unverified one
        let config = if u.https {
            Some(match &self.tls {
                TlsSource::Fixed(c) => Arc::clone(c),
                TlsSource::Native => default_tls_config().map_err(FetchError::Tls)?,
            })
        } else {
            None
        };
        let started = Instant::now();
        let deadline = started + self.total_timeout;
        let addrs: Vec<SocketAddr> = (u.host.as_str(), u.port)
            .to_socket_addrs()
            .map_err(|e| FetchError::Connect(format!("could not resolve {}: {e}", u.host)))?
            .collect();
        let mut tcp = None;
        let mut last = String::from("no address");
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, self.connect_timeout) {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last = format!("{addr}: {e}"),
            }
        }
        let tcp = tcp.ok_or_else(|| FetchError::Connect(last))?;
        let _ = tcp.set_nodelay(true);
        let tcp = Bounded { tcp, deadline, per_io: self.io_timeout };
        let mut stream: Box<dyn Stream> = if u.https {
            let name = rustls::pki_types::ServerName::try_from(u.host.clone())
                .map_err(|_| FetchError::Url("the host is not a valid TLS server name".into()))?;
            let conn = rustls::ClientConnection::new(config.clone().expect("resolved before dialling for an https url"), name).map_err(|e| FetchError::Tls(e.to_string()))?;
            Box::new(rustls::StreamOwned::new(conn, tcp))
        } else {
            Box::new(tcp)
        };
        let host_header = if (u.https && u.port == 443) || (!u.https && u.port == 80) { u.host.clone() } else { format!("{}:{}", u.host, u.port) };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: iris-browser-install\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            u.path, host_header
        );
        stream.write_all(request.as_bytes()).map_err(|e| tls_or_connect(&e, "sending the request"))?;
        stream.flush().map_err(|e| tls_or_connect(&e, "sending the request"))?;
        let (head, mut body) = read_head(&mut stream, deadline)?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let mut parts = status_line.splitn(3, ' ');
        let (version, status) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err(FetchError::Protocol("the status line is not HTTP/1.x".into()));
        }
        let code: u16 = status.parse().map_err(|_| FetchError::Protocol("the status code is not a number".into()))?;
        if (300..400).contains(&code) {
            return Err(FetchError::Redirect(code));
        }
        if code != 200 {
            return Err(FetchError::Status(code));
        }
        let mut length: Option<u64> = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                return Err(FetchError::Protocol("a header line with no colon".into()));
            };
            let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
            match name.as_str() {
                "content-length" => {
                    let n: u64 = value.parse().map_err(|_| FetchError::Protocol("a Content-Length that is not a number".into()))?;
                    if length.is_some_and(|prev| prev != n) {
                        return Err(FetchError::Protocol("two different Content-Length headers".into()));
                    }
                    length = Some(n);
                }
                "transfer-encoding" => return Err(FetchError::Protocol("a Transfer-Encoding, which iris does not decode".into())),
                "content-encoding" if !value.eq_ignore_ascii_case("identity") => {
                    return Err(FetchError::Protocol("a Content-Encoding, which iris does not decode".into()));
                }
                _ => {}
            }
        }
        let length = length.ok_or_else(|| FetchError::Protocol("no Content-Length".into()))?;
        if length != expected_len {
            return Err(FetchError::Length { got: length, want: expected_len });
        }
        let mut got: u64 = 0;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if !body.is_empty() {
                let take = body.len().min((length - got) as usize);
                sink.write_all(&body[..take]).map_err(FetchError::Sink)?;
                got += take as u64;
                body.clear();
            }
            if got == length {
                return Ok(got);
            }
            if Instant::now() >= deadline {
                return Err(FetchError::Timeout("the whole transfer".into()));
            }
            let want = buf.len().min((length - got) as usize);
            match stream.read(&mut buf[..want]) {
                Ok(0) => return Err(FetchError::Short { got, want: length }),
                Ok(n) => body.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if timed_out(&e) => return Err(FetchError::Timeout(format!("no data for {:?}", self.io_timeout))),
                Err(e) => {
                    // a TLS close_notify missing at the end of a body of the right length is not an error, but one in the middle is
                    if got > 0 && e.kind() == io::ErrorKind::UnexpectedEof {
                        return Err(FetchError::Short { got, want: length });
                    }
                    return Err(tls_or_connect(&e, "reading the body"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_parsed_and_the_odd_ones_refused() {
        let u = parse_url("https://storage.googleapis.com/a/b.zip").unwrap();
        assert_eq!((u.https, u.host.as_str(), u.port, u.path.as_str()), (true, "storage.googleapis.com", 443, "/a/b.zip"));
        let u = parse_url("http://127.0.0.1:8080/x").unwrap();
        assert_eq!((u.https, u.host.as_str(), u.port), (false, "127.0.0.1", 8080));
        let u = parse_url("http://[::1]:9/x").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("::1", 9));
        for bad in [
            "ftp://x/y", "https://", "https://x", "https://u@x/y", "https://x:0/y", "https://x:99999/y", "https://x/a b",
            "https://x/a#frag", "https://x\\y/z", "https://[::1/x", "https:///x",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_plain_http_url_is_refused_by_the_shipped_fetcher() {
        let mut sink = Vec::new();
        let e = Net::new().get("http://127.0.0.1:1/x", 1, &mut sink).unwrap_err();
        assert_eq!(e.cause(), "url");
        // and so is a plain http url to a name, even with the test door open
        let e = Net::new().allow_plain_loopback().get("http://example.com/x", 1, &mut sink).unwrap_err();
        assert_eq!(e.cause(), "url");
    }
}
