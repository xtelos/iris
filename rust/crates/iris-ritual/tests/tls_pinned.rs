//! The pinned sandbox path of the TLS preflight (P8-32 slice A; slice C's profiles port calls it): `preflight::check_sandbox` keeps the host name for SNI
//! and the name check, dials the declared loopback address and trusts ONLY the declared `ca_file`, as `preflight._sandbox_connection` does.
//!
//! The certificates are made with the `openssl` command line tool, which this test REQUIRES (it fails, never skips, without it: a TLS test that did not
//! make its certificate has proved nothing) and the servers are `rustls` in this process. The frozen Python's answers to the same shapes are held by
//! `tls_differential.rs` (`sandbox-*`); this file pins the intended outcomes where a reader can see them.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use iris_ritual::preflight::{self, Preflight, SandboxPin};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir() -> Dir {
    let p = std::env::temp_dir().join(format!("iris-tls-pinned-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&p).unwrap();
    Dir(p)
}

/// A self-signed certificate for `name`, as `openssl req -x509` makes it: `CA:TRUE` by default, `CA:FALSE` when `leaf` says so.
fn self_signed(d: &Path, file: &str, name: &str, leaf: bool) -> (PathBuf, PathBuf) {
    let (cert, key) = (d.join(format!("{file}.pem")), d.join(format!("{file}.key")));
    let mut cmd = Command::new("openssl");
    cmd.args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650", "-subj"])
        .arg(format!("/CN={name}"))
        .args(["-addext", &format!("subjectAltName=DNS:{name}")])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert);
    if leaf {
        cmd.args(["-addext", "basicConstraints=critical,CA:FALSE"]);
    }
    let out = cmd.output().expect("`openssl` must run: this test never skips");
    assert!(out.status.success(), "openssl req failed: {}", String::from_utf8_lossy(&out.stderr));
    (cert, key)
}

/// Serve `cert` over TLS on a loopback port, answering every request `200 OK`. The thread ends with the process.
fn serve(cert: &Path, key: &Path) -> u16 {
    let chain = CertificateDer::pem_file_iter(cert).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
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

fn probe(host: &str, port: u16, ca: &Path) -> Preflight {
    preflight::check_sandbox(&format!("https://{host}:{port}/"), Duration::from_secs(5), &SandboxPin { name: "p5", connect: IpAddr::V4(Ipv4Addr::LOCALHOST), ca_file: ca }).unwrap()
}

fn reason(p: &Preflight) -> String {
    p.reason.clone().unwrap_or_default()
}

#[test]
fn a_pinned_self_signed_certificate_is_its_own_anchor_whether_or_not_it_is_marked_ca() {
    let d = dir();
    for (label, leaf) in [("ca-true", false), ("ca-false", true)] {
        let (cert, key) = self_signed(&d.0, label, "sandbox.test", leaf);
        let port = serve(&cert, &key);
        // `sandbox.test` resolves nowhere: the connect goes to the declared address, and the name is kept for SNI and the name check
        let p = probe("sandbox.test", port, &cert);
        assert_eq!((p.ok, p.status, p.reason.clone()), (true, Some(200), None), "{label}: {p:?}");
        assert_eq!((p.host.as_deref(), p.port), (Some("sandbox.test"), Some(u32::from(port))));
    }
}

#[test]
fn the_wrong_pin_is_refused_in_openssls_words() {
    let d = dir();
    let (cert, key) = self_signed(&d.0, "served", "sandbox.test", false);
    let (other, _) = self_signed(&d.0, "other", "sandbox.test", false);
    let port = serve(&cert, &key);
    let p = probe("sandbox.test", port, &other);
    assert!(!p.ok && p.status.is_none(), "{p:?}");
    assert!(reason(&p).contains("SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1007))"), "{}", reason(&p));
}

#[test]
fn the_wrong_name_is_refused_even_when_the_pin_is_right() {
    let d = dir();
    let (cert, key) = self_signed(&d.0, "served", "sandbox.test", true);
    let port = serve(&cert, &key);
    let p = probe("other.test", port, &cert);
    assert!(!p.ok, "{p:?}");
    assert!(reason(&p).contains("certificate verify failed: Hostname mismatch, certificate is not valid for 'other.test'. (_ssl.c:1007))"), "{}", reason(&p));
}

#[test]
fn a_ca_file_openssl_cannot_use_is_a_refusal_before_anything_is_dialled() {
    let d = dir();
    let junk = d.0.join("junk.pem");
    std::fs::write(&junk, "not a certificate\n").unwrap();
    // nothing listens here: if the refusal came after a dial, the reason would say `nothing listening`
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let p = probe("sandbox.test", port, &junk);
    assert!(!p.ok);
    assert_eq!(reason(&p), format!("sandbox refused: sandbox 'p5': ca_file '{}' is not a usable certificate file (SSLError); nothing was dialled", junk.display()));
    let gone = d.0.join("absent.pem");
    let p = probe("sandbox.test", port, &gone);
    assert!(reason(&p).ends_with("is not a usable certificate file (FileNotFoundError); nothing was dialled"), "{}", reason(&p));
}

#[test]
fn a_plain_http_sandbox_is_dialled_at_the_declared_address_too() {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let ca = Path::new("/nonexistent/never-read.pem");
    let p = preflight::check_sandbox(&format!("http://sandbox.test:{port}/"), Duration::from_secs(5), &SandboxPin { name: "p5", connect: IpAddr::V4(Ipv4Addr::LOCALHOST), ca_file: ca }).unwrap();
    assert_eq!((p.ok, p.status), (true, Some(204)), "{p:?}");
}
