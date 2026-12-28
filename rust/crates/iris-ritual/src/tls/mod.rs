//! The TLS half of the preflight (P8-32): a client handshake whose certificate verdict is OpenSSL's, and the failure texts the frozen Python prints.
//!
//! The transport is `rustls` with the `ring` provider (the stack `iris-browser`'s installer already uses: no crate enters the tree for this). Only the
//! CERTIFICATE VERDICT is not rustls's: [`verify`] reproduces what `X509_verify_cert` says for the context `ssl.create_default_context()` builds
//! (and `create_default_context(cafile=...)` for a sandbox), because the verdict's reason quotes OpenSSL's words and a certificate OpenSSL accepts
//! (a pinned self-signed one marked `CA:TRUE`) is one webpki refuses. Every rustls failure that is not a certificate verdict is translated to the
//! `ssl` module's own exception class and message, `(_ssl.c:N)` suffix included: the N is the line of the frozen interpreter's build (measured on
//! 3.10.12, OpenSSL 3.0.2), because the comparator reads the whole sentence.

pub mod der;
pub mod store;
pub mod verify;
pub mod x509;

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iris_os::errno::{self, Errno};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

use self::store::Store;
use self::verify::{Host, VerifyFail};

/// `_ssl.c` line of a handshake failure as the conformance goldens recorded it (3.10.12, 3.10.12-1~22.04.18). The box's live `python3.10` 3.10.12-1~22.04.19 now prints 1009; the goldens are the
/// reference (the frozen Python is going away), so this stays 1007 and `tests/tls_golden_lines.rs` holds it against them.
pub const HANDSHAKE_LINE: u32 = 1007;
/// `_ssl.c` line of a failure while reading after the handshake (an alert that arrives with the response).
pub const READ_LINE: u32 = 2589;
/// `_ssl.c` line carried by the handshake's own timeout. It is a fact of the interpreter's PACKAGE build, not of 3.10.12: Ubuntu's `python3.10` 3.10.12-1~22.04.18 said 990 and
/// 3.10.12-1~22.04.19 (this box, upgraded 2026-12-09) says 992, while the other two lines above did not move. `tls_differential.rs` and `preflight_deadline.rs` hold it against the live interpreter.
pub const HANDSHAKE_TIMEOUT_LINE: u32 = 992;

/// A failure in the Python's own spelling: `Class: message`. `ssl` is true for an `ssl.SSLError` (the port is answering, the certificate or the
/// scheme is the problem), which the preflight words differently from every other failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fail {
    pub ssl: bool,
    pub text: String,
}

impl Fail {
    fn ssl(class: &str, message: &str) -> Fail {
        Fail { ssl: true, text: format!("{class}: {message}") }
    }
}

/// What a handshake signed with a scheme TLS 1.3 does not allow is called (the symbol and sentence of `SSL_R_WRONG_SIGNATURE_TYPE`), carried as a general error.
const WRONG_SIGNATURE_TYPE: &str = "WRONG_SIGNATURE_TYPE";
/// The same for an ECDSA scheme over a key on another curve than the scheme names (`SSL_R_WRONG_CURVE`): TLS 1.3 binds the curve to the scheme, TLS 1.2 does not.
const WRONG_CURVE: &str = "WRONG_CURVE";

/// The signature schemes TLS 1.3 allows for a handshake signature (RFC 8446 section 4.2.3: ECDSA over the three NIST curves, RSASSA-PSS, EdDSA). rustls keeps
/// its own list private.
fn allowed_in_tls13(scheme: SignatureScheme) -> bool {
    use SignatureScheme as S;
    matches!(scheme, S::ECDSA_NISTP256_SHA256 | S::ECDSA_NISTP384_SHA384 | S::ECDSA_NISTP521_SHA512 | S::RSA_PSS_SHA256 | S::RSA_PSS_SHA384 | S::RSA_PSS_SHA512 | S::ED25519 | S::ED448)
}

/// The failure of a certificate check, carried through rustls's error type so the words survive it.
#[derive(Debug)]
struct Refused(VerifyFail);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "certificate verify failed: {}", self.0.text)
    }
}
impl std::error::Error for Refused {}

/// The certificate verifier: OpenSSL's verdict over this store for this host, and rustls's own signature arithmetic for the handshake.
#[derive(Debug)]
struct Verifier {
    store: Store,
    host: Host,
    algs: WebPkiSupportedAlgorithms,
}

fn other(f: VerifyFail) -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::new(Refused(f)))))
}

impl Verifier {
    fn signed_by_leaf(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct, tls13: bool) -> Result<HandshakeSignatureValid, rustls::Error> {
        let Some(leaf) = x509::Cert::parse(cert.as_ref()) else {
            return Err(rustls::Error::InvalidCertificate(CertificateError::BadEncoding));
        };
        // TLS 1.3 signs a handshake only with the schemes `supported_in_tls13` names (no PKCS#1 v1.5, no SHA-1): a server that uses another is refused as OpenSSL
        // refuses it, `WRONG_SIGNATURE_TYPE` (security audit 5). rustls's own `verify_tls13_signature`, which this replaces, asks the same first.
        if tls13 && !allowed_in_tls13(dss.scheme) {
            return Err(rustls::Error::General(WRONG_SIGNATURE_TYPE.to_string()));
        }
        let Some((_, algs)) = self.algs.mapping.iter().find(|(s, _)| *s == dss.scheme) else {
            return Err(rustls::Error::InvalidCertificate(CertificateError::BadSignature));
        };
        let take = if tls13 { 1 } else { algs.len() };
        // the scheme's key type must be the key type of the certificate (`rsa_pss_rsae_sha256` is not an EC key's, and an RSA-PSS key is not an `rsae` one): the
        // chain's signatures are bound the same way (`signature_holds`), and the handshake's were not (security audit 6)
        // a scheme that no algorithm of the leaf's own key type answers is `WRONG_SIGNATURE_TYPE` in OpenSSL's words (`tls_check_sigalg`), not a bad signature
        let mut of_the_keys_type = algs.iter().take(take).filter(|a| a.public_key_alg_id().as_ref() == leaf.spki_alg.as_slice()).peekable();
        if of_the_keys_type.peek().is_none() {
            // an EC key under an ECDSA scheme of another curve is `WRONG_CURVE` (TLS 1.3 only: the first algorithm of an ECDSA scheme is its own curve's)
            let ecdsa_scheme = matches!(dss.scheme, SignatureScheme::ECDSA_NISTP256_SHA256 | SignatureScheme::ECDSA_NISTP384_SHA384 | SignatureScheme::ECDSA_NISTP521_SHA512);
            let ec_key = der::expect(&leaf.spki_alg, der::OID).is_some_and(|(oid, _)| oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
            return Err(rustls::Error::General(if tls13 && ecdsa_scheme && ec_key { WRONG_CURVE } else { WRONG_SIGNATURE_TYPE }.to_string()));
        }
        if of_the_keys_type.any(|a| a.verify_signature(&leaf.spki_key, message, dss.signature()).is_ok()) {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(CertificateError::BadSignature))
        }
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        let bad = || rustls::Error::InvalidCertificate(CertificateError::BadEncoding);
        let leaf = x509::Cert::parse(end_entity.as_ref()).ok_or_else(bad)?;
        let sent = intermediates.iter().map(|c| x509::Cert::parse(c.as_ref()).ok_or_else(bad)).collect::<Result<Vec<_>, _>>()?;
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        verify::verify(&leaf, &sent, &self.store, &self.host, now, &self.algs).map_err(other)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signed_by_leaf(message, cert, dss, false)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signed_by_leaf(message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// `ssl.SSLError`'s reason for a received alert: the upper-case symbol and the sentence OpenSSL prints (`SSL_R_*` and its string).
fn alert_words(d: AlertDescription) -> Option<&'static str> {
    use AlertDescription as A;
    Some(match d {
        A::UnexpectedMessage => "sslv3 alert unexpected message",
        A::BadRecordMac => "sslv3 alert bad record mac",
        A::DecryptionFailed => "tlsv1 alert decryption failed",
        A::RecordOverflow => "tlsv1 alert record overflow",
        A::DecompressionFailure => "sslv3 alert decompression failure",
        A::HandshakeFailure => "sslv3 alert handshake failure",
        A::NoCertificate => "sslv3 alert no certificate",
        A::BadCertificate => "sslv3 alert bad certificate",
        A::UnsupportedCertificate => "sslv3 alert unsupported certificate",
        A::CertificateRevoked => "sslv3 alert certificate revoked",
        A::CertificateExpired => "sslv3 alert certificate expired",
        A::CertificateUnknown => "sslv3 alert certificate unknown",
        A::IllegalParameter => "sslv3 alert illegal parameter",
        A::UnknownCA => "tlsv1 alert unknown ca",
        A::AccessDenied => "tlsv1 alert access denied",
        A::DecodeError => "tlsv1 alert decode error",
        A::DecryptError => "tlsv1 alert decrypt error",
        A::ExportRestriction => "tlsv1 alert export restriction",
        A::ProtocolVersion => "tlsv1 alert protocol version",
        A::InsufficientSecurity => "tlsv1 alert insufficient security",
        A::InternalError => "tlsv1 alert internal error",
        A::InappropriateFallback => "tlsv1 alert inappropriate fallback",
        A::UserCanceled => "tlsv1 alert user cancelled",
        A::NoRenegotiation => "tlsv1 alert no renegotiation",
        A::MissingExtension => "tlsv13 alert missing extension",
        A::UnsupportedExtension => "tlsv1 unsupported extension",
        A::CertificateUnobtainable => "tlsv1 certificate unobtainable",
        A::UnrecognisedName => "tlsv1 unrecognized name",
        A::BadCertificateStatusResponse => "tlsv1 bad certificate status response",
        A::BadCertificateHashValue => "tlsv1 bad certificate hash value",
        A::UnknownPSKIdentity => "tlsv1 alert unknown psk identity",
        A::CertificateRequired => "tlsv13 alert certificate required",
        A::NoApplicationProtocol => "tlsv1 alert no application protocol",
        _ => return None,
    })
}

fn reason_symbol(sentence: &str) -> String {
    sentence.to_ascii_uppercase().replace(' ', "_")
}

/// A rustls error as the exception the `ssl` module would have raised for the same event.
fn from_rustls(e: &rustls::Error, line: u32) -> Fail {
    use rustls::Error as E;
    match e {
        E::InvalidCertificate(CertificateError::Other(o)) => match o.0.downcast_ref::<Refused>() {
            Some(r) => Fail::ssl("SSLCertVerificationError", &format!("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {} (_ssl.c:{line})", r.0.text)),
            None => Fail::ssl("SSLError", &format!("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {o} (_ssl.c:{line})")),
        },
        // a certificate or signature that could not be read: not a verdict OpenSSL words the same way, so the closest honest sentence
        E::InvalidCertificate(c) => Fail::ssl("SSLError", &format!("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {c:?} (_ssl.c:{line})")),
        E::General(g) if g == WRONG_CURVE => Fail::ssl("SSLError", &format!("[SSL: WRONG_CURVE] wrong curve (_ssl.c:{line})")),
        E::General(g) if g == WRONG_SIGNATURE_TYPE => Fail::ssl("SSLError", &format!("[SSL: WRONG_SIGNATURE_TYPE] wrong signature type (_ssl.c:{line})")),
        E::AlertReceived(AlertDescription::CloseNotify) => Fail::ssl("SSLZeroReturnError", &format!("TLS/SSL connection has been closed (EOF) (_ssl.c:{line})")),
        E::AlertReceived(d) => match alert_words(*d) {
            Some(sentence) => Fail::ssl("SSLError", &format!("[SSL: {}] {sentence} (_ssl.c:{line})", reason_symbol(sentence))),
            None => Fail::ssl("SSLError", &format!("[SSL] tls alert {d:?} (_ssl.c:{line})")),
        },
        // the peer's first bytes are not a TLS record: a plain HTTP server, or any other protocol
        E::InvalidMessage(_) =>Fail::ssl("SSLError", &format!("[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:{line})")),
        E::PeerIncompatible(_) => Fail::ssl("SSLError", &format!("[SSL: UNSUPPORTED_PROTOCOL] unsupported protocol (_ssl.c:{line})")),
        other => Fail::ssl("SSLError", &format!("[SSL] {other} (_ssl.c:{line})")),
    }
}

fn inner_rustls(e: &io::Error) -> Option<&rustls::Error> {
    e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>())
}

/// What a read or write on the TLS stream says when it fails, in the Python's words, or None for an error the plain mapping already covers (a reset, a
/// broken pipe, an errno).
#[must_use]
pub fn stream_failure(e: &io::Error, write: bool) -> Option<Fail> {
    if let Some(re) = inner_rustls(e) {
        return Some(from_rustls(re, READ_LINE));
    }
    use io::ErrorKind::{TimedOut, WouldBlock};
    if matches!(e.kind(), TimedOut | WouldBlock) && e.raw_os_error().is_none_or(|n| matches!(errno::classify(n), Some(Errno::Again | Errno::TimedOut))) {
        let op = if write { "write" } else { "read" };
        return Some(Fail { ssl: false, text: format!("TimeoutError: The {op} operation timed out") });
    }
    None
}

/// A connection that is plain TCP or TLS over it, read and written the same way.
pub enum Conn {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, Deadlined>>),
}

impl Conn {
    #[must_use]
    pub fn is_tls(&self) -> bool {
        matches!(self, Conn::Tls(_))
    }

    /// Arm the read timeout of the socket underneath.
    pub fn set_read_timeout(&self, d: Option<Duration>) {
        let _ = match self {
            Conn::Plain(s) => s.set_read_timeout(d),
            Conn::Tls(s) => s.sock.tcp.set_read_timeout(d),
        };
    }

    /// Bound everything the connection reads from now on by one deadline, each socket read armed with the lesser of `per_read` and what is left. A plain
    /// connection makes one socket read per `read`, so its caller arms that read ([`Conn::set_read_timeout`]); a TLS `read` keeps reading the socket until a whole
    /// record has arrived, and a server that sends the record a byte at a time kept it as long as the bytes kept coming (review, P8-32 round 4), so here the
    /// bound is on the socket under the TLS layer, where every one of those reads passes.
    pub fn bound_answer(&mut self, deadline: Instant, per_read: Duration) {
        if let Conn::Tls(s) = self {
            s.sock.deadline = Some(deadline);
            s.sock.armed_for = per_read;
            s.sock.eager = true;
        }
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            // `suppress_ragged_eofs`: a peer that closes without a close_notify is an end of stream, as the Python's SSLSocket reads it
            Conn::Tls(s) => match s.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                other => other,
            },
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

fn client_config(store: Store, host: Host) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3")
        // The verifier below is the ONLY one: it checks the chain, the key strength, the name, the signatures and the dates (`verify::verify`), and
        // refuses what it cannot evaluate. rustls names the extension point "dangerous" because a verifier is where an implementation can go wrong.
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier { store, host, algs }))
        .with_no_client_auth();
    // `http.client.HTTPSConnection` offers `http/1.1` through ALPN
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}

/// The handshake over `tcp` to a server whose name is `host`, verified against `store`, within `timeout` as a whole (the `ssl` module's deadline).
/// `io_fail` turns a socket error that is not TLS's into the Python's own `Class: message`.
pub fn handshake(tcp: TcpStream, host: &str, store: Store, timeout: Duration, io_fail: &dyn Fn(&io::Error) -> Fail) -> Result<Conn, Fail> {
    let name = match Host::parse(host) {
        Host::Ip(bytes, _) => {
            let ip = if bytes.len() == 4 { IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]) } else { IpAddr::from(<[u8; 16]>::try_from(bytes.as_slice()).expect("16 bytes")) };
            ServerName::IpAddress(ip.into())
        }
        // a name rustls cannot send as SNI still goes through the check by name; it is sent with no SNI
        Host::Dns(d) => ServerName::try_from(d).unwrap_or(ServerName::IpAddress(IpAddr::V4(Ipv4Addr::UNSPECIFIED).into())),
    };
    let config = client_config(store, Host::parse(host));
    let mut conn = ClientConnection::new(config, name).map_err(|e| from_rustls(&e, HANDSHAKE_LINE))?;
    // ONE DEADLINE FOR THE WHOLE HANDSHAKE (the `ssl` module's): `complete_io` loops by itself until the handshake is done, so a timeout set once before it
    // bounds each read and never the handshake, and a server that sends a large message a byte at a time kept the run for as long as it liked (security audit
    // F2). Every socket operation below goes through `Deadlined`, which re-arms the timeout to what is LEFT and refuses to start one after the deadline.
    let handshake_end = Instant::now() + timeout;
    let mut sock = Deadlined { tcp, deadline: Some(handshake_end), armed_for: timeout, eager: false };
    while conn.is_handshaking() {
        if handshake_end.saturating_duration_since(Instant::now()).is_zero() {
            return Err(handshake_timeout());
        }
        if let Err(e) = conn.complete_io(&mut sock) {
            return Err(handshake_failure(&e, io_fail));
        }
    }
    // the exchange that follows has the probe's own bound per read, not the sliver of the handshake's deadline the last read was armed with; the caller
    // bounds the answer as a whole ([`Conn::bound_answer`])
    sock.deadline = None;
    let _ = sock.tcp.set_read_timeout(Some(timeout));
    let _ = sock.tcp.set_write_timeout(Some(timeout));
    Ok(Conn::Tls(Box::new(StreamOwned::new(conn, sock))))
}

/// The socket under the TLS layer, with an optional deadline over every operation it makes: no read starts after it. It serves the handshake and, after
/// [`Conn::bound_answer`], the answer.
///
/// * The HANDSHAKE (`eager` false): once less than half of the time is left each read is armed with what is LEFT (the probe armed `armed_for` before the handshake
///   began, and a read that starts early enough takes that, so an ordinary handshake makes exactly the system calls it always made: a TLS server that closes the
///   moment its handshake is done is a race between its close and the client's first write, and extra calls between the client's reads move it). The worst case is
///   one and a half times the timeout for a server that stalls its first reads, and the timeout for one that sends a byte at a time (the case the deadline is for).
/// * The ANSWER (`eager` true): every read is armed with the lesser of `armed_for` (the probe's own per-read bound) and what is left, so the answer as a whole
///   ends at the deadline however it is cut into reads, as the plain connection's does.
///
/// Writes are not re-armed: a handshake's are a few hundred bytes into an empty socket, and the request is written before the answer's deadline begins.
pub struct Deadlined {
    tcp: TcpStream,
    deadline: Option<Instant>,
    armed_for: Duration,
    eager: bool,
}

impl Deadlined {
    fn left(&self) -> io::Result<Option<Duration>> {
        let Some(deadline) = self.deadline else { return Ok(None) };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() { Err(io::Error::from(io::ErrorKind::TimedOut)) } else { Ok(Some(left)) }
    }
}

impl Read for Deadlined {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.left()? {
            if self.eager {
                let _ = self.tcp.set_read_timeout(Some(left.min(self.armed_for)));
            } else if left * 2 < self.armed_for {
                let _ = self.tcp.set_read_timeout(Some(left));
            }
        }
        self.tcp.read(buf)
    }
}

impl Write for Deadlined {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.left()?;
        self.tcp.write(buf)
    }

    // rustls writes the records it has queued with ONE vectored write, and a wrapper that kept the default `write_vectored` would send only the first of them
    // per call: the handshake's records would leave in separate segments, a different conversation from the one the Python (and this code before the
    // deadline) has with the server
    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.left()?;
        self.tcp.write_vectored(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

fn handshake_timeout() -> Fail {
    Fail { ssl: false, text: format!("TimeoutError: _ssl.c:{HANDSHAKE_TIMEOUT_LINE}: The handshake operation timed out") }
}

fn handshake_failure(e: &io::Error, io_fail: &dyn Fn(&io::Error) -> Fail) -> Fail {
    if let Some(re) = inner_rustls(e) {
        return from_rustls(re, HANDSHAKE_LINE);
    }
    use io::ErrorKind::{TimedOut, UnexpectedEof, WouldBlock};
    match e.kind() {
        UnexpectedEof => Fail::ssl("SSLEOFError", &format!("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:{HANDSHAKE_LINE})")),
        WouldBlock | TimedOut if e.raw_os_error().is_none_or(|n| matches!(errno::classify(n), Some(Errno::Again | Errno::TimedOut))) => handshake_timeout(),
        _ => io_fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Round 3 (mutation re-run): a read or a write that STARTS after the handshake's deadline is refused without touching the socket. In a real handshake this
    /// is reachable only in the microseconds between one read's return and the next call, so no server can show it; the wrapper is held directly.
    #[test]
    fn a_read_or_write_after_the_deadline_is_refused_and_the_socket_is_left_alone() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        peer.set_nonblocking(true).unwrap();
        let past = Instant::now().checked_sub(Duration::from_secs(1)).expect("an instant a second ago");
        let mut bounded = Deadlined { tcp, deadline: Some(past), armed_for: Duration::from_secs(1), eager: false };
        let timed_out = |r: io::Result<usize>| r.map_err(|e| e.kind());
        assert_eq!(timed_out(bounded.write(b"x")), Err(io::ErrorKind::TimedOut));
        assert_eq!(timed_out(bounded.write_vectored(&[io::IoSlice::new(b"y")])), Err(io::ErrorKind::TimedOut));
        assert_eq!(timed_out(bounded.read(&mut [0u8; 4])), Err(io::ErrorKind::TimedOut));
        let mut got = [0u8; 4];
        let seen = (&peer).read(&mut got).map_err(|e| e.kind());
        assert_eq!(seen, Err(io::ErrorKind::WouldBlock), "nothing was written to the socket after the deadline");
    }
}
