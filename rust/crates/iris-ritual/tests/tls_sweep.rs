//! What the TLS mutation sweep of P8-32 slice C found no test for: the cases a verifier with one check removed or loosened answered as the frozen Python does.
//! (The scenarios that can be compared with the frozen Python are in `tls_differential.rs`, `tests/data/tls_scenarios.py`; these four cannot.)
//!
//! * the date boundaries, to the SECOND, against `openssl verify -attime` (a certificate is expired AT its `notAfter`: the Rust accepted that last second);
//! * a handshake signed by a key that is not the certificate's (the certificate chain is trusted, the server cannot prove it owns it);
//! * a pinned `ca_file` store never reads the system store;
//! * the certificate store of the system context finds what the box trusts (the premise of the one above).
//!
//! The certificates are made with the `openssl` command line tool, which these tests REQUIRE (they fail, never skip, without it).

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use iris_ritual::preflight::{self, SandboxPin};
use iris_ritual::tls::store::Store;
use iris_ritual::tls::verify::{self, Host};
use iris_ritual::tls::x509;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir() -> Dir {
    let p = std::env::temp_dir().join(format!("iris-tls-sweep-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&p).unwrap();
    Dir(p)
}

/// A self-signed certificate for `name` valid for `days` days from now, as `openssl req -x509` makes it (`CA:TRUE` by default).
fn self_signed(d: &Path, file: &str, name: &str, days: u32) -> (PathBuf, PathBuf) {
    let (cert, key) = (d.join(format!("{file}.pem")), d.join(format!("{file}.key")));
    let out = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", &days.to_string(), "-subj"])
        .arg(format!("/CN={name}"))
        .args(["-addext", &format!("subjectAltName=DNS:{name}")])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .expect("`openssl` must run: this test never skips");
    assert!(out.status.success(), "openssl req failed: {}", String::from_utf8_lossy(&out.stderr));
    (cert, key)
}

fn algs() -> rustls::crypto::WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

#[test]
fn the_validity_window_is_openssls_to_the_second() {
    // `openssl verify -attime T` is the oracle (OpenSSL 3.0.2 here, the library of the frozen Python): valid at notBefore, expired AT notAfter.
    let d = dir();
    let (cert, _) = self_signed(&d.0, "window", "window.test", 2);
    let parsed = x509::pem_certs(&std::fs::read_to_string(&cert).unwrap()).unwrap();
    let leaf = &parsed[0];
    let store = Store::from_ca_file(&cert).expect("a usable ca file");
    let (nb, na) = (leaf.not_before, leaf.not_after);
    assert_eq!(na - nb, 2 * 86400, "two days, to the second");
    for (label, t) in [("a second before notBefore", nb - 1), ("at notBefore", nb), ("a second after notBefore", nb + 1), ("a second before notAfter", na - 1), ("at notAfter", na), ("a second after notAfter", na + 1)] {
        let out = Command::new("openssl").args(["verify", "-attime", &t.to_string(), "-CAfile"]).arg(&cert).arg(&cert).output().expect("openssl verify");
        let said = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        let openssl_ok = out.status.success() && said.contains(": OK");
        let mine = verify::verify(leaf, &[], &store, &Host::parse("window.test"), t, &algs());
        match (&mine, openssl_ok) {
            (Ok(()), true) => {}
            (Err(e), false) => {
                let word = if t < nb { "certificate is not yet valid" } else { "certificate has expired" };
                assert!(said.contains(word) && e.text == word, "{label}: openssl said {said:?}, the Rust {e:?}");
            }
            _ => panic!("{label} ({t}): openssl ok={openssl_ok} ({said:?}), the Rust says {mine:?}"),
        }
    }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Serve the certificate in `cert` over TLS on a loopback port, with the signing key in `key` (which need not be the certificate's: rustls only checks that
/// when asked, and this server is not asked).
fn serve(cert: &Path, key: &Path) -> u16 {
    let chain = CertificateDer::pem_file_iter(cert).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    let signing = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(chain, signing)))));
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

fn probe(port: u16, ca: &Path) -> preflight::Preflight {
    preflight::check_sandbox(&format!("https://sandbox.test:{port}/"), Duration::from_secs(5), &SandboxPin { name: "p5", connect: IpAddr::V4(Ipv4Addr::LOCALHOST), ca_file: ca }).unwrap()
}

#[test]
fn a_server_that_presents_a_trusted_certificate_but_signs_the_handshake_with_another_key_is_refused() {
    let d = dir();
    let (cert, key) = self_signed(&d.0, "owner", "sandbox.test", 30);
    let (_, thief_key) = self_signed(&d.0, "thief", "sandbox.test", 30);
    // the control: the certificate with its own key is accepted, so the refusal below is the signature and nothing else
    let p = probe(serve(&cert, &key), &cert);
    assert_eq!((p.ok, p.status), (true, Some(200)), "{p:?}");
    let p = probe(serve(&cert, &thief_key), &cert);
    assert!(!p.ok && p.status.is_none(), "a certificate whose owner cannot sign for it must never be trusted: {p:?}");
    let reason = p.reason.clone().unwrap_or_default();
    assert!(reason.contains("SSL") && reason.contains("certificate verify failed"), "{reason}");
}

/// The box's own bundle of trusted roots, found where the compiled-in directory of the Python's libssl keeps it.
fn system_bundle() -> PathBuf {
    ["/etc/ssl/certs/ca-certificates.crt", "/usr/lib/ssl/cert.pem", "/etc/pki/tls/cert.pem", "/etc/ssl/cert.pem"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .expect("no system certificate bundle on this box: this test needs one to know what the system store trusts (it never skips)")
}

#[test]
fn a_store_built_from_a_ca_file_never_reads_the_system_store_and_the_system_store_does_read_it() {
    let bundle = std::fs::read_to_string(system_bundle()).unwrap();
    let roots = x509::pem_certs(&bundle).expect("the system bundle parses");
    let root = roots.first().expect("the system bundle holds a certificate");
    // the premise: the system context finds that root (through the file or the hashed directory) with no environment saying where to look
    assert!(!Store::system(&|_| None).by_subject(&root.subject_canon).is_empty(), "the system store finds none of its own roots");
    // a sandbox's `ca_file` is the WHOLE of its trust
    let d = dir();
    let (pinned, _) = self_signed(&d.0, "pin", "sandbox.test", 30);
    let store = Store::from_ca_file(&pinned).expect("a usable ca file");
    assert!(store.by_subject(&root.subject_canon).is_empty(), "a pinned store trusted a root of the system store");
    let own = x509::pem_certs(&std::fs::read_to_string(&pinned).unwrap()).unwrap();
    assert_eq!(store.by_subject(&own[0].subject_canon).len(), 1, "and it trusts the pinned certificate");
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("`openssl` must run: this test never skips");
    assert!(out.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn of_two_trusted_certificates_for_one_key_the_one_valid_at_this_very_second_is_the_issuer() {
    // A (one day) and B (three days) are two certificates of one name for ONE key. At the second A's `notAfter` begins, OpenSSL says A has expired and prefers B, so a
    // leaf verified at exactly that second is trusted through B. An issuer search that still took A valid there would take A first and say the chain has expired.
    let d = dir();
    let p = |f: &str| d.0.join(f).to_string_lossy().into_owned();
    openssl(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &p("root.key")]);
    for (file, days) in [("a.pem", "1"), ("b.pem", "3")] {
        openssl(&["req", "-x509", "-new", "-key", &p("root.key"), "-days", days, "-subj", "/CN=Rolled", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=keyCertSign", "-out", &p(file)]);
    }
    openssl(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &p("leaf.key")]);
    openssl(&["req", "-new", "-key", &p("leaf.key"), "-subj", "/CN=leaf", "-out", &p("leaf.csr")]);
    std::fs::write(d.0.join("leaf.ext"), "basicConstraints=CA:FALSE\nsubjectAltName=DNS:leaf.test\n").unwrap();
    openssl(&["x509", "-req", "-in", &p("leaf.csr"), "-CA", &p("b.pem"), "-CAkey", &p("root.key"), "-days", "2", "-extfile", &p("leaf.ext"), "-out", &p("leaf.pem")]);
    let bundle = format!("{}{}", std::fs::read_to_string(d.0.join("a.pem")).unwrap(), std::fs::read_to_string(d.0.join("b.pem")).unwrap());
    std::fs::write(d.0.join("bundle.pem"), bundle).unwrap();
    let a = x509::pem_certs(&std::fs::read_to_string(d.0.join("a.pem")).unwrap()).unwrap();
    let leaf = x509::pem_certs(&std::fs::read_to_string(d.0.join("leaf.pem")).unwrap()).unwrap();
    let at = a[0].not_after;
    let oracle = Command::new("openssl").args(["verify", "-attime", &at.to_string(), "-CAfile", &p("bundle.pem"), &p("leaf.pem")]).output().expect("openssl verify");
    assert!(oracle.status.success(), "the premise: OpenSSL trusts the leaf through B at the second A expires: {}", String::from_utf8_lossy(&oracle.stdout));
    let store = Store::from_ca_file(&d.0.join("bundle.pem")).expect("a usable ca file");
    let got = verify::verify(&leaf[0], &[], &store, &Host::parse("leaf.test"), at, &algs());
    assert_eq!(got, Ok(()), "at the second the older certificate expires the chain is still trusted through the newer");
}
