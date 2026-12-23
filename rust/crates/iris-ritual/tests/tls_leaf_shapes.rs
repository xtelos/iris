//! Two handshakes no OpenSSL server can be made to serve, held to the frozen Python's answer (P8-32 round 3; security audit items 5 and 8).
//!
//! * **A TLS 1.3 handshake signed with `rsa_pkcs1_sha256`.** TLS 1.3 forbids PKCS#1 v1.5 for the handshake signature (RFC 8446 section 4.2.3); OpenSSL's client
//!   answers `[SSL: WRONG_SIGNATURE_TYPE]`. A server that signs that way has to be written: this test's server is `rustls` with a signing key of its own that
//!   signs with `ring`'s PKCS#1 scheme whatever the client offered. The same key over TLS 1.2 is the control (PKCS#1 is allowed there, both accept), and so
//!   is the ordinary RSA-PSS key over TLS 1.3.
//! * **A proxy certificate as the LEAF.** `tls_scenarios.py` serves one as an intermediate (an OpenSSL server will not serve one as its own certificate), so
//!   the leaf case is made here: a chain `proxy -> end-entity certificate -> CA`, the proxy carrying `proxyCertInfo`, served by `rustls` which checks nothing
//!   of the kind. The control is the same chain without the extension (an end-entity certificate that issues a certificate: `invalid CA certificate`).
//!
//! Every certificate is made with the `openssl` command line tool, which this test REQUIRES (it fails, never skips: a TLS test that did not make its
//! certificate has proved nothing), the frozen Python is `python3` (it too is required), and the trust is `SSL_CERT_FILE` on both sides, the way the
//! preflight reads it for a plain `https` target. The server is in this process, on loopback; nothing else is dialled. The one normalisation is the
//! `(_ssl.c:N)` line number of the interpreter's own build, which `tls_differential.rs` pins separately.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iris_ritual::preflight::{self, Preflight};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

/// The tests of this file set `SSL_CERT_FILE` for the process; one at a time.
static ENV: Mutex<()> = Mutex::new(());

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir() -> Dir {
    let p = std::env::temp_dir().join(format!("iris-tls-leaf-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&p).unwrap();
    Dir(p)
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("`openssl` must run: this test never skips");
    assert!(out.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// `<name>.pem` and `<name>.key` for a certificate with subject `subj`, signed by `issuer` (a self-signed CA when `None`), carrying `ext` (extension lines).
fn issue(d: &Path, name: &str, subj: &str, issuer: Option<&str>, key_spec: &[&str], ext: &str) -> (PathBuf, PathBuf) {
    let (pem, key, csr, extf) = (d.join(format!("{name}.pem")), d.join(format!("{name}.key")), d.join(format!("{name}.csr")), d.join(format!("{name}.ext")));
    let mut req = vec!["req", "-new", "-nodes", "-keyout", s(&key), "-out", s(&csr), "-subj", subj];
    req.extend_from_slice(key_spec);
    openssl(&req);
    std::fs::write(&extf, ext).unwrap();
    match issuer {
        None => openssl(&["x509", "-req", "-in", s(&csr), "-signkey", s(&key), "-out", s(&pem), "-days", "3650", "-extfile", s(&extf)]),
        Some(ca) => {
            let (ca_pem, ca_key) = (d.join(format!("{ca}.pem")), d.join(format!("{ca}.key")));
            openssl(&["x509", "-req", "-in", s(&csr), "-CA", s(&ca_pem), "-CAkey", s(&ca_key), "-CAcreateserial", "-out", s(&pem), "-days", "3650", "-extfile", s(&extf)]);
        }
    }
    (pem, key)
}

const RSA: &[&str] = &["-newkey", "rsa:2048"];
const EC: &[&str] = &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"];
const CA_EXT: &str = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n";
const LEAF_EXT: &str = "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\nkeyUsage=digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\n";
const EE_EXT: &str = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nsubjectKeyIdentifier=hash\n";
const PROXY_EXT: &str = "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\nkeyUsage=digitalSignature\nproxyCertInfo=critical,language:id-ppl-anyLanguage\n";
const PLAIN_UNDER_EE_EXT: &str = "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\nkeyUsage=digitalSignature\n";

/// A key that signs the TLS handshake with `rsa_pkcs1_sha256` whatever the client offered: what `rustls` itself never does over TLS 1.3.
#[derive(Debug)]
struct Pkcs1Key(Arc<ring::signature::RsaKeyPair>);

#[derive(Debug)]
struct Pkcs1Signer(Arc<ring::signature::RsaKeyPair>);

impl SigningKey for Pkcs1Key {
    fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(Pkcs1Signer(self.0.clone())))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

impl Signer for Pkcs1Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut sig = vec![0u8; self.0.public().modulus_len()];
        self.0.sign(&ring::signature::RSA_PKCS1_SHA256, &ring::rand::SystemRandom::new(), message, &mut sig).map_err(|_| rustls::Error::General("pkcs1 signing failed".into()))?;
        Ok(sig)
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::RSA_PKCS1_SHA256
    }
}

/// A key whose signature is made by `openssl dgst -sign` and announced under whatever scheme the test names: what `ring` cannot sign (SHA-256 over a P-384 key,
/// RSA-PSS by a key whose algorithm is `RSASSA-PSS`) and `rustls` would never pair.
#[derive(Debug)]
struct ShellKey {
    key: PathBuf,
    scheme: SignatureScheme,
    algorithm: SignatureAlgorithm,
    digest_args: Vec<String>,
}

#[derive(Debug)]
struct ShellSigner {
    key: PathBuf,
    scheme: SignatureScheme,
    digest_args: Vec<String>,
}

impl SigningKey for ShellKey {
    fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(ShellSigner { key: self.key.clone(), scheme: self.scheme, digest_args: self.digest_args.clone() }))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

impl Signer for ShellSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut child = Command::new("openssl")
            .args(&self.digest_args)
            .arg("-sign")
            .arg(&self.key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        child.stdin.take().unwrap().write_all(message).map_err(|e| rustls::Error::General(e.to_string()))?;
        let out = child.wait_with_output().map_err(|e| rustls::Error::General(e.to_string()))?;
        if out.status.success() { Ok(out.stdout) } else { Err(rustls::Error::General("openssl dgst -sign failed".into())) }
    }
    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[derive(Clone, Copy)]
enum Sign {
    /// the ordinary key of the certificate, whatever rustls picks (RSA-PSS or ECDSA over TLS 1.3)
    Ordinary,
    /// `rsa_pkcs1_sha256`, always
    Pkcs1,
    /// the signature `openssl dgst` makes with the key, announced as `scheme`
    Shell(SignatureScheme, SignatureAlgorithm, &'static [&'static str]),
}

/// Serve `chain` (the files, leaf first) over TLS on loopback, answering every request `200 OK`. `only_tls12` limits the server to TLS 1.2.
fn serve(chain: &[&Path], key_path: &Path, sign: Sign, only_tls12: bool) -> u16 {
    let key = key_path;
    let certs: Vec<CertificateDer<'static>> = chain.iter().flat_map(|p| CertificateDer::pem_file_iter(p).unwrap().collect::<Result<Vec<_>, _>>().unwrap()).collect();
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    let provider = Arc::new(default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if only_tls12 { &[&rustls::version::TLS12] } else { rustls::ALL_VERSIONS };
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(versions).unwrap().with_no_client_auth();
    let config = match sign {
        // through a resolver, not `with_single_cert`: that parses the leaf with webpki and refuses a critical extension it does not know, proxyCertInfo included
        Sign::Ordinary => {
            let signing = provider.key_provider.load_private_key(key).expect("a key rustls can sign with");
            builder.with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(certs, signing)))))
        }
        Sign::Pkcs1 => {
            let PrivateKeyDer::Pkcs8(p8) = &key else { panic!("openssl writes a PKCS#8 key") };
            let pair = ring::signature::RsaKeyPair::from_pkcs8(p8.secret_pkcs8_der()).expect("an RSA key");
            builder.with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(certs, Arc::new(Pkcs1Key(Arc::new(pair))))))))
        }
        Sign::Shell(scheme, algorithm, args) => {
            let shell = ShellKey { key: key_path.to_path_buf(), scheme, algorithm, digest_args: args.iter().map(|a| (*a).to_string()).collect() };
            builder.with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(certs, Arc::new(shell))))))
        }
    };
    let config = Arc::new(config);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(mut tcp) = tcp else { return };
            let config = config.clone();
            std::thread::spawn(move || {
                let Ok(mut conn) = rustls::ServerConnection::new(config) else { return };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut buf = [0u8; 1024];
                if tls.read(&mut buf).is_ok() {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                    let _ = tls.flush();
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
            });
        }
    });
    port
}

/// The frozen Python's `preflight.check(url)` as `(ok, status, reason)` for the nth call of this test, RECORDED from the frozen tree at the cutover (`tests/data/frozen/tls_leaf_shapes.json`, keyed
/// `<test name>#<n>`; `$PORT` is the run's own port): no Python runs here, and a call with no recorded answer fails. `ca` is only the trust the recording was made with, which is the same file's role
/// here: the server this test builds is the same shape each run.
fn python_check(url: &str, _ca: &Path) -> (bool, Option<i64>, String) {
    thread_local!(static CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });
    let n = CALLS.with(|c| {
        c.set(c.get() + 1);
        c.get()
    });
    let key = format!("{}#{n}", std::thread::current().name().unwrap_or("?"));
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/tls_leaf_shapes.json");
    let doc = iris_state::json::loads(&std::fs::read(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", path.display()))).expect("the recording parses");
    let row = doc.get("answers").and_then(|a| a.get(&key)).unwrap_or_else(|| panic!("the frozen Python's recording has no answer for {key}"));
    let port = url.rsplit_once(':').map(|(_, rest)| rest.trim_end_matches('/')).expect("a port");
    let status = match row.get("status") {
        Some(iris_verdict::Value::Int(i)) => Some(*i),
        _ => None,
    };
    let reason = row.get("reason").and_then(iris_verdict::Value::as_str).unwrap_or("").replace("$PORT", port);
    (matches!(row.get("ok"), Some(iris_verdict::Value::Bool(true))), status, reason)
}

fn mask_lines(t: &str) -> String {
    let mut out = String::new();
    let mut rest = t;
    while let Some(i) = rest.find("(_ssl.c:") {
        let (head, tail) = rest.split_at(i + "(_ssl.c:".len());
        out.push_str(head);
        out.push('N');
        rest = &tail[tail.bytes().take_while(u8::is_ascii_digit).count()..];
    }
    out.push_str(rest);
    out
}

fn rust_check(url: &str, ca: &Path) -> Preflight {
    let _g = ENV.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: every test of this binary holds `ENV` while it reads or writes the environment, and the threads this process runs besides (the servers) never read it.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", ca);
        std::env::remove_var("SSL_CERT_DIR");
    }
    preflight::check(url, Duration::from_secs(5)).expect("a url")
}

/// The Rust answer and the Python's for `https://localhost:<port>/`, equal after the line-number mask; returns the pair for the caller's own assertion.
fn both(port: u16, ca: &Path) -> (Preflight, (bool, Option<i64>, String)) {
    let url = format!("https://localhost:{port}/");
    let (r, p) = (rust_check(&url, ca), python_check(&url, ca));
    let got = (r.ok, r.status.map(i64::from), mask_lines(r.reason.as_deref().unwrap_or("")));
    assert_eq!(got, (p.0, p.1, mask_lines(&p.2)), "the Rust preflight and the frozen Python's answer for {url} differ");
    (r, p)
}

#[test]
fn a_tls13_handshake_signed_with_pkcs1_is_wrong_signature_type_as_openssl_says() {
    let d = dir();
    let ca = issue(&d.0, "ca", "/CN=Leaf Shapes CA", None, RSA, CA_EXT);
    let leaf = issue(&d.0, "leaf", "/CN=localhost", Some("ca"), RSA, LEAF_EXT);
    // TLS 1.3, the handshake signed with rsa_pkcs1_sha256: refused by both, in the same words
    let port = serve(&[&leaf.0], &leaf.1, Sign::Pkcs1, false);
    let (r, _) = both(port, &ca.0);
    assert!(!r.ok, "{r:?}");
    assert!(r.reason.as_deref().unwrap_or("").contains("[SSL: WRONG_SIGNATURE_TYPE] wrong signature type"), "{r:?}");
    // the controls: the same key and certificate over TLS 1.2 (PKCS#1 is allowed there), and rustls's own RSA-PSS over TLS 1.3, are accepted by both
    let tls12 = serve(&[&leaf.0], &leaf.1, Sign::Pkcs1, true);
    let (r, _) = both(tls12, &ca.0);
    assert_eq!((r.ok, r.status), (true, Some(200)), "TLS 1.2 with PKCS#1 is allowed: {r:?}");
    let pss = serve(&[&leaf.0], &leaf.1, Sign::Ordinary, false);
    let (r, _) = both(pss, &ca.0);
    assert_eq!((r.ok, r.status), (true, Some(200)), "{r:?}");
}

#[test]
fn a_proxy_certificate_as_the_leaf_is_refused_as_openssl_refuses_it() {
    let d = dir();
    let ca = issue(&d.0, "ca", "/CN=Leaf Shapes CA", None, RSA, CA_EXT);
    let ee = issue(&d.0, "ee", "/CN=end-entity", Some("ca"), EC, EE_EXT);
    // a proxy certificate: the issuer's subject plus one more commonName, signed by the end-entity certificate, carrying proxyCertInfo
    let proxy = issue(&d.0, "proxy", "/CN=end-entity/CN=proxy", Some("ee"), EC, PROXY_EXT);
    let port = serve(&[&proxy.0, &ee.0], &proxy.1, Sign::Ordinary, false);
    let (r, _) = both(port, &ca.0);
    assert!(!r.ok && r.status.is_none(), "a proxy certificate must never be accepted: {r:?}");
    // the control: the same shape without the extension is an end-entity certificate that issued a certificate
    let plain = issue(&d.0, "plain", "/CN=end-entity/CN=plain", Some("ee"), EC, PLAIN_UNDER_EE_EXT);
    let port = serve(&[&plain.0, &ee.0], &plain.1, Sign::Ordinary, false);
    let (r, _) = both(port, &ca.0);
    assert!(!r.ok && r.status.is_none(), "{r:?}");
}

const EC384: &[&str] = &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"];
const RSA_PSS: &[&str] = &["-newkey", "rsa-pss", "-pkeyopt", "rsa_keygen_bits:2048"];

#[test]
fn a_handshake_scheme_that_is_not_the_leaf_keys_type_is_refused_by_both() {
    let d = dir();
    let ca = issue(&d.0, "ca", "/CN=Leaf Shapes CA", None, RSA, CA_EXT);
    // an RSA-PSS KEY (SPKI algorithm RSASSA-PSS) signing under rsa_pss_RSAE_sha256: the key bytes are an RSA key's and the signature is a valid PSS one, so only
    // the binding of the scheme's key type to the certificate's key type refuses it (security audit 6)
    let pss = issue(&d.0, "pss", "/CN=localhost", Some("ca"), RSA_PSS, LEAF_EXT);
    let port = serve(
        &[&pss.0],
        &pss.1,
        Sign::Shell(SignatureScheme::RSA_PSS_SHA256, SignatureAlgorithm::RSA, &["dgst", "-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32", "-sigopt", "rsa_mgf1_md:sha256"]),
        false,
    );
    let (r, _) = both(port, &ca.0);
    assert!(!r.ok, "{r:?}");
    // a P-384 key signing under ecdsa_secp256r1_sha256: TLS 1.3 binds the curve to the scheme, TLS 1.2 does not
    let p384 = issue(&d.0, "p384", "/CN=localhost", Some("ca"), EC384, LEAF_EXT);
    let args: &[&str] = &["dgst", "-sha256"];
    let port = serve(&[&p384.0], &p384.1, Sign::Shell(SignatureScheme::ECDSA_NISTP256_SHA256, SignatureAlgorithm::ECDSA, args), false);
    let (r, _) = both(port, &ca.0);
    assert!(!r.ok, "TLS 1.3 binds the curve to the scheme: {r:?}");
    let port = serve(&[&p384.0], &p384.1, Sign::Shell(SignatureScheme::ECDSA_NISTP256_SHA256, SignatureAlgorithm::ECDSA, args), true);
    let (r, _) = both(port, &ca.0);
    assert_eq!((r.ok, r.status), (true, Some(200)), "TLS 1.2 does not: {r:?}");
}

const EC521: &[&str] = &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp521r1"];

/// A KNOWN LIMIT, in the safe direction, pinned so that a change is deliberate: `ring` (the signature arithmetic `rustls` supplies) verifies no P-521 signature,
/// so a server whose certificate has a P-521 key is refused by the Rust preflight where OpenSSL, through the frozen Python, accepts it. Chrome accepts such a
/// server too, so the preflight can say `unreachable` for a page Chrome could load. It never says `ok` for a page OpenSSL would refuse.
#[test]
fn a_p521_server_is_refused_where_openssl_accepts_it() {
    let d = dir();
    let ca = issue(&d.0, "ca", "/CN=Leaf Shapes CA", None, RSA, CA_EXT);
    let p521 = issue(&d.0, "p521", "/CN=localhost", Some("ca"), EC521, LEAF_EXT);
    let args: &[&str] = &["dgst", "-sha512"];
    let port = serve(&[&p521.0], &p521.1, Sign::Shell(SignatureScheme::ECDSA_NISTP521_SHA512, SignatureAlgorithm::ECDSA, args), false);
    let url = format!("https://localhost:{port}/");
    let (r, p) = (rust_check(&url, &ca.0), python_check(&url, &ca.0));
    assert_eq!((p.0, p.1), (true, Some(200)), "the oracle accepts a P-521 server: {p:?}");
    assert!(!r.ok && r.status.is_none(), "the Rust preflight cannot verify P-521 and refuses (the safe direction): {r:?}");
}
