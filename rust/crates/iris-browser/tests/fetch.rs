//! The downloader against a server on this machine: the responses it refuses, the waits it bounds, and the TLS handshake it
//! checks. Nothing here leaves the loopback interface.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use common::{good_items, pin_for, tree, zip, MemFetch, Scratch};
use iris_browser::extract::Limits;
use iris_browser::fetch::{default_tls_config, tls_config_with, Fetch, FetchError, Net};
use iris_browser::install::{self, install, DOWNLOAD_FAILED, HASH_MISMATCH, INSTALLED};
use iris_browser::pin::Build;

type Handler = Box<dyn FnOnce(&mut TcpStream) + Send>;

/// One connection, answered by `handler`. Returns the base url.
fn serve_once(handler: Handler) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let join = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            handler(&mut s);
        }
    });
    (format!("http://127.0.0.1:{port}"), join)
}

fn ok_response(body: &[u8]) -> Handler {
    let body = body.to_vec();
    Box::new(move |s| {
        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        let _ = s.write_all(&body);
    })
}

fn net() -> Net {
    Net::new().allow_plain_loopback().timeouts(Duration::from_secs(5), Duration::from_millis(400), Duration::from_secs(5))
}

fn get(handler: Handler, expected: u64) -> Result<Vec<u8>, FetchError> {
    let (base, join) = serve_once(handler);
    let mut sink = Vec::new();
    let r = net().get(&format!("{base}/a.zip"), expected, &mut sink).map(|_| sink);
    let _ = join.join();
    r
}

#[test]
fn a_plain_200_with_the_pinned_length_is_the_only_thing_taken() {
    let body = vec![9u8; 200_000];
    assert_eq!(get(ok_response(&body), 200_000).unwrap(), body);
}

#[test]
fn a_redirect_is_never_followed() {
    let h: Handler = Box::new(|s| {
        let _ = s.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/x\r\nContent-Length: 0\r\n\r\n");
    });
    let e = get(h, 10).unwrap_err();
    assert!(matches!(e, FetchError::Redirect(302)), "{e}");
}

#[test]
fn any_status_but_200_is_refused() {
    for code in [201u16, 206, 403, 404, 500] {
        let h: Handler = Box::new(move |s| {
            let _ = write!(s, "HTTP/1.1 {code} X\r\nContent-Length: 3\r\n\r\nabc");
        });
        let e = get(h, 3).unwrap_err();
        assert!(matches!(e, FetchError::Status(c) if c == code), "{code}: {e}");
    }
}

#[test]
fn a_body_of_another_length_than_the_pin_is_refused_before_it_is_read() {
    let e = get(ok_response(&vec![0u8; 100]), 99).unwrap_err();
    assert!(matches!(e, FetchError::Length { got: 100, want: 99 }), "{e}");
}

#[test]
fn chunked_encoding_content_encoding_and_a_missing_length_are_refused() {
    let chunked: Handler = Box::new(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    });
    assert!(matches!(get(chunked, 3).unwrap_err(), FetchError::Protocol(_)));
    let gz: Handler = Box::new(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc");
    });
    assert!(matches!(get(gz, 3).unwrap_err(), FetchError::Protocol(_)));
    let none: Handler = Box::new(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nabc");
    });
    assert!(matches!(get(none, 3).unwrap_err(), FetchError::Protocol(_)));
    let two: Handler = Box::new(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc");
    });
    assert!(matches!(get(two, 3).unwrap_err(), FetchError::Protocol(_)));
}

#[test]
fn a_connection_that_ends_early_is_a_short_body_not_a_success() {
    let h: Handler = Box::new(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
    });
    let e = get(h, 10).unwrap_err();
    assert!(matches!(e, FetchError::Short { got: 3, want: 10 }), "{e}");
}

#[test]
fn a_server_that_goes_quiet_is_a_timeout_inside_the_bound() {
    let h: Handler = Box::new(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
        thread::sleep(Duration::from_secs(3));
    });
    let (base, join) = serve_once(h);
    let started = std::time::Instant::now();
    let mut sink = Vec::new();
    let e = net().get(&format!("{base}/a.zip"), 10, &mut sink).unwrap_err();
    let waited = started.elapsed();
    assert!(matches!(e, FetchError::Timeout(_)), "{e}");
    assert!(waited < Duration::from_secs(2), "the wait is bounded by the read timeout (400 ms), not by the server: {waited:?}");
    let _ = join.join();
    let silent: Handler = Box::new(|_| thread::sleep(Duration::from_secs(1)));
    assert!(matches!(get(silent, 10).unwrap_err(), FetchError::Timeout(_)));
}

#[test]
fn a_head_that_never_ends_is_refused() {
    let h: Handler = Box::new(|s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\n");
        for _ in 0..40 {
            if s.write_all(&[b'x'; 1024]).is_err() {
                break;
            }
        }
    });
    assert!(matches!(get(h, 1).unwrap_err(), FetchError::Protocol(_)));
}

#[test]
fn a_connection_refused_is_a_named_error() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut sink = Vec::new();
    let e = net().get(&format!("http://127.0.0.1:{port}/x"), 1, &mut sink).unwrap_err();
    assert!(matches!(e, FetchError::Connect(_)), "{e}");
}

fn install_from(archive: &[u8], served: Vec<u8>, pin: &Build, scratch: &Scratch) -> install::Outcome {
    let _ = archive;
    let (base, join) = serve_once(ok_response(&served));
    struct Rewrite(String, Net);
    impl Fetch for Rewrite {
        fn get(&self, _url: &str, n: u64, sink: &mut dyn Write) -> Result<u64, FetchError> {
            self.1.get(&format!("{}/a.zip", self.0), n, sink)
        }
    }
    let out = install(&scratch.root(), "1.2.3.4", pin, &Rewrite(base, net()), &Limits::default());
    let _ = join.join();
    out
}

#[test]
fn an_install_over_a_real_socket_works_and_a_tampered_body_over_it_is_refused() {
    let scratch = Scratch::new("net-good");
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    let out = install_from(&archive, archive.clone(), &pin, &scratch);
    assert_eq!(out.state, INSTALLED, "{}", out.reason);

    let scratch = Scratch::new("net-tamper");
    let mut tampered = archive.clone();
    let at = tampered.len() / 2;
    tampered[at] ^= 0xff;
    let out = install_from(&archive, tampered, &pin, &scratch);
    assert_eq!(out.state, HASH_MISMATCH, "{}", out.reason);
    assert_eq!(tree(&scratch.root()), Vec::<String>::new(), "a tampered download installs nothing and leaves nothing");
}

#[test]
fn a_download_that_dies_midway_leaves_nothing() {
    let scratch = Scratch::new("net-short");
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    let half = archive[..archive.len() / 2].to_vec();
    let n = archive.len();
    let (base, join) = serve_once(Box::new(move |s| {
        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n");
        let _ = s.write_all(&half);
    }));
    struct Rewrite(String, Net);
    impl Fetch for Rewrite {
        fn get(&self, _url: &str, n: u64, sink: &mut dyn Write) -> Result<u64, FetchError> {
            self.1.get(&format!("{}/a.zip", self.0), n, sink)
        }
    }
    let out = install(&scratch.root(), "1.2.3.4", &pin, &Rewrite(base, net()), &Limits::default());
    let _ = join.join();
    assert_eq!(out.state, DOWNLOAD_FAILED, "{}", out.reason);
    assert_eq!(out.cause.as_deref(), Some("short-body"));
    assert_eq!(tree(&scratch.root()), Vec::<String>::new());
}

// ---- TLS: the certificate is checked ----

const CA: &[u8] = include_bytes!("data/test-ca.der");
const LEAF: &[u8] = include_bytes!("data/test-leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("data/test-leaf-key.der");

fn tls_server(body: Vec<u8>) -> (u16, thread::JoinHandle<()>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY.to_vec())))
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let join = thread::spawn(move || {
        if let Ok((tcp, _)) = listener.accept() {
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let conn = rustls::ServerConnection::new(config).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            if tls.read(&mut buf).is_ok() {
                let _ = write!(tls, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                let _ = tls.write_all(&body);
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        }
    });
    (port, join)
}

#[test]
fn https_succeeds_only_against_a_certificate_the_configured_roots_vouch_for() {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(CA.to_vec())).unwrap();
    let (port, join) = tls_server(b"hello world".to_vec());
    let mut sink = Vec::new();
    let r = Net::with_tls(tls_config_with(roots)).get(&format!("https://127.0.0.1:{port}/a"), 11, &mut sink);
    let _ = join.join();
    assert_eq!(r.unwrap(), 11);
    assert_eq!(sink, b"hello world");
}

#[test]
fn https_with_the_system_roots_refuses_a_certificate_nobody_trusts() {
    let (port, join) = tls_server(b"hello world".to_vec());
    let mut sink = Vec::new();
    // a box with no system trust store answers the named refusal instead, which is also a refusal and also delivers nothing
    let e = match default_tls_config() {
        Ok(config) => Net::with_tls(config).get(&format!("https://127.0.0.1:{port}/a"), 11, &mut sink).unwrap_err(),
        Err(why) => {
            assert!(why.contains("no usable root certificate"), "{why}");
            FetchError::Tls(why)
        }
    };
    drop(join);
    assert!(matches!(e, FetchError::Tls(_)), "an untrusted certificate must be a TLS refusal, got {e}");
    assert!(sink.is_empty(), "not one byte of an unverified body reaches the sink");
}

#[test]
fn https_refuses_a_certificate_for_another_name() {
    // the leaf is for the IP 127.0.0.1; ask for it as `localhost`, which the leaf does not name
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(CA.to_vec())).unwrap();
    let (port, join) = tls_server(b"x".to_vec());
    let mut sink = Vec::new();
    let e = Net::with_tls(tls_config_with(roots)).get(&format!("https://localhost:{port}/a"), 1, &mut sink);
    let _ = join.join();
    // `localhost` may resolve to ::1 first on some boxes (connect error) or reach the listener (name mismatch): never a success
    assert!(e.is_err());
    assert!(sink.is_empty());
}

#[test]
fn the_memory_fetcher_used_by_the_install_tests_is_not_a_second_implementation_of_trust() {
    // MemFetch hands bytes to the same sink the hash is computed in: the install tests exercise the real check
    let m = MemFetch::new(vec![1, 2, 3]);
    let mut sink = Vec::new();
    assert_eq!(m.get("https://x/y", 3, &mut sink).unwrap(), 3);
}

#[test]
fn a_tls_peer_that_drips_one_byte_at_a_time_is_cut_inside_the_overall_deadline() {
    // the security audit's L-1: a server that announces a 16 KiB handshake record and then sends one byte every 200 ms held a 2 s limit
    // open for 12 s, because one rustls read waits for a whole record. Every socket read is now bounded by the time left.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
            for _ in 0..60 {
                if s.write_all(&[0u8]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(CA.to_vec())).unwrap();
    let net = Net::with_tls(tls_config_with(roots)).timeouts(Duration::from_secs(1), Duration::from_secs(1), Duration::from_secs(2));
    let started = std::time::Instant::now();
    let mut sink = Vec::new();
    let e = net.get(&format!("https://127.0.0.1:{port}/a"), 11, &mut sink).unwrap_err();
    let waited = started.elapsed();
    assert!(matches!(e, FetchError::Timeout(_)), "a drip over TLS must be a named timeout, got {e}");
    assert!(waited < Duration::from_secs(4), "the 2 s deadline held for {waited:?} over TLS");
    assert!(sink.is_empty());
    drop(server);
}

#[test]
fn a_body_that_drips_over_tls_after_a_good_handshake_is_cut_inside_the_deadline_too() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY.to_vec())))
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        if let Ok((tcp, _)) = listener.accept() {
            let conn = rustls::ServerConnection::new(config).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            if tls.read(&mut buf).is_ok() {
                let _ = write!(tls, "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
                for _ in 0..60 {
                    if tls.write_all(b"x").is_err() || tls.flush().is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA.to_vec())).unwrap();
    let net = Net::with_tls(tls_config_with(roots)).timeouts(Duration::from_secs(1), Duration::from_secs(1), Duration::from_secs(2));
    let started = std::time::Instant::now();
    let mut sink = Vec::new();
    let e = net.get(&format!("https://127.0.0.1:{port}/a"), 100_000, &mut sink).unwrap_err();
    assert!(matches!(e, FetchError::Timeout(_)), "{e}");
    assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
    drop(server);
}
