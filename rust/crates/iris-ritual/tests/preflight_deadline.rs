//! The preflight's overall deadlines (P8-32 round 2, security audit F2 and F4).
//!
//! F2: the TLS handshake was bounded per read, not as a whole. `rustls`'s `complete_io` loops until the handshake is done, so a server that declares a large
//! handshake message and sends it one byte at a time kept the run for as long as the bytes kept coming (the frozen Python answers `The handshake operation timed
//! out` at the timeout, because `ssl` has one deadline for the whole handshake). F4: after the connection the answer had only a per-read bound, and an endless
//! run of `100 Continue` had none at all; the Python has no overall bound there either, so the Rust gives one (three times the probe's timeout, which no server
//! that answers in two or three reads comes near) and says it in the words of a read that timed out.
//!
//! Round 4 (review): the https answer was bounded per `Conn::read`, which is a LOOP of socket reads for one TLS record; the last two tests are the encrypted
//! drip and the control that a slow https server is still judged. Their certificate is made by the `openssl` tool, which they REQUIRE (never a skip).
//!
//! Every server is a `TcpListener` thread of this test on loopback (a `rustls` server where the test is https). Nothing else is dialled.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iris_ritual::preflight::{self, Preflight, SandboxPin};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// A loopback server: each connection is read once (the request or the ClientHello) and handed to `serve`, on its own thread. Stops when dropped.
struct Server {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl Server {
    fn start(serve: impl Fn(std::net::TcpStream) + Send + Sync + 'static) -> Server {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let (s, serve) = (stop.clone(), Arc::new(serve));
        std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((conn, _)) => {
                        let serve = serve.clone();
                        std::thread::spawn(move || {
                            let _ = conn.set_nonblocking(false);
                            let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
                            serve(conn);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Server { port, stop }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// The preflight, run on a thread so a probe that never returns fails THIS test instead of hanging it.
fn check_within(url: String, timeout: Duration, give_up: Duration) -> Result<(Preflight, Duration), String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let t = Instant::now();
        let out = preflight::check(&url, timeout);
        let _ = tx.send((out, t.elapsed()));
    });
    match rx.recv_timeout(give_up) {
        Ok((Ok(pf), took)) => Ok((pf, took)),
        Ok((Err(e), _)) => Err(format!("ValueError: {}", e.0)),
        Err(_) => Err(format!("the probe was still running after {give_up:?}")),
    }
}

/// The frozen Python's `preflight.check(url, timeout)` as `(ok, reason)` for the nth call of this test: RECORDED from the frozen tree at the cutover (`tests/data/frozen/preflight_deadline.json`,
/// keyed `<test name>#<n>`, `$PORT` the run's own port); no Python runs here and a call with no recorded answer fails. The server each call dialled is the one this test starts, the same each run.
fn python_check(url: &str, timeout: f64, limit: Duration) -> (bool, String) {
    python_check_env(url, timeout, limit, &[])
}

/// [`python_check`] where the recording was made with `SSL_CERT_FILE` naming the one certificate the frozen Python's default context trusted (`env` only says so here).
fn python_check_env(url: &str, _timeout: f64, _limit: Duration, _env: &[(&str, &Path)]) -> (bool, String) {
    thread_local!(static CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });
    let n = CALLS.with(|c| {
        c.set(c.get() + 1);
        c.get()
    });
    let key = format!("{}#{n}", std::thread::current().name().unwrap_or("?"));
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/preflight_deadline.json");
    let doc = iris_state::json::loads(&std::fs::read(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", path.display()))).expect("the recording parses");
    let row = doc.get("answers").and_then(|a| a.get(&key)).unwrap_or_else(|| panic!("the frozen Python's recording has no answer for {key}"));
    let port = url.rsplit_once(':').map(|(_, rest)| rest.trim_end_matches('/')).expect("a port");
    let ok = matches!(row.get("ok"), Some(iris_verdict::Value::Bool(true)));
    (ok, row.get("reason").and_then(iris_verdict::Value::as_str).unwrap_or("").replace("$PORT", port))
}

fn drip_handshake(mut conn: std::net::TcpStream) {
    // read the ClientHello, then declare a 64 KB ServerHello and deliver it one byte per 0.3 s, each byte in a record of its own
    let mut buf = [0u8; 4096];
    let _ = conn.read(&mut buf);
    if conn.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0xFF, 0xFF]).is_err() {
        return;
    }
    for _ in 0..200 {
        std::thread::sleep(Duration::from_millis(300));
        if conn.write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x00]).is_err() {
            return;
        }
    }
}

#[test]
fn a_tls_handshake_dripped_a_byte_at_a_time_ends_at_the_timeout_in_the_pythons_words() {
    let server = Server::start(drip_handshake);
    let url = format!("https://127.0.0.1:{}/", server.port);
    let (pf, took) = check_within(url.clone(), Duration::from_secs(1), Duration::from_secs(12)).expect("the handshake is bounded as a whole");
    assert!(!pf.ok);
    let reason = pf.reason.clone().unwrap_or_default();
    assert!(reason.contains("The handshake operation timed out"), "{reason}");
    assert!(took < Duration::from_secs(4), "ended at the timeout, not when the bytes stopped: {took:?}");
    let (py_ok, py_reason) = python_check(&url, 1.0, Duration::from_secs(15));
    assert!(!py_ok);
    // the Python's port is its own socket's: the sentence is otherwise the same
    assert_eq!(reason.replace(&server.port.to_string(), "PORT"), py_reason.replace(&server.port.to_string(), "PORT"), "the Rust says what the Python says");
}

#[test]
fn an_answer_dripped_a_byte_at_a_time_ends_at_the_overall_deadline() {
    let server = Server::start(|mut conn| {
        let mut buf = [0u8; 4096];
        let _ = conn.read(&mut buf);
        // a status line that never ends
        for _ in 0..10_000 {
            if conn.write_all(b"X").is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    });
    let (pf, took) = check_within(format!("http://127.0.0.1:{}/", server.port), Duration::from_secs(1), Duration::from_secs(12)).expect("the answer is bounded as a whole");
    assert!(!pf.ok);
    assert!(pf.reason.clone().unwrap_or_default().contains("TimeoutError: timed out"), "{:?}", pf.reason);
    assert!(took < Duration::from_secs(6), "three times the probe's timeout, not the length of the drip: {took:?}");
}

#[test]
fn an_endless_run_of_100_continue_ends_at_the_overall_deadline() {
    let server = Server::start(|mut conn| {
        let mut buf = [0u8; 4096];
        let _ = conn.read(&mut buf);
        for _ in 0..100_000 {
            if conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let (pf, took) = check_within(format!("http://127.0.0.1:{}/", server.port), Duration::from_secs(1), Duration::from_secs(12)).expect("the run of 100 Continue is bounded");
    assert!(!pf.ok);
    assert!(pf.reason.clone().unwrap_or_default().contains("TimeoutError: timed out"), "{:?}", pf.reason);
    assert!(took < Duration::from_secs(6), "{took:?}");
}

#[test]
fn a_server_that_answers_slowly_in_two_pieces_is_judged_as_before() {
    // the status line arrives in two chunks 1.3 s apart under a 2 s timeout: each read is inside its bound, so the Python takes it, and so does the Rust
    let server = Server::start(|mut conn| {
        let mut buf = [0u8; 4096];
        let _ = conn.read(&mut buf);
        let _ = conn.write_all(b"HTTP/1.1 20");
        std::thread::sleep(Duration::from_millis(1300));
        let _ = conn.write_all(b"0 OK\r\nContent-Length: 0\r\n\r\n");
    });
    let url = format!("http://127.0.0.1:{}/", server.port);
    let (pf, took) = check_within(url.clone(), Duration::from_secs(2), Duration::from_secs(12)).expect("answers");
    assert!(pf.ok && pf.status == Some(200), "{:?}", pf.reason);
    assert!(took >= Duration::from_millis(1200) && took < Duration::from_secs(4), "{took:?}");
    let (py_ok, _) = python_check(&url, 2.0, Duration::from_secs(15));
    assert!(py_ok, "the oracle takes the same server");
}

#[test]
fn a_handshake_that_stalls_late_is_cut_at_the_deadline_not_a_full_timeout_after_the_stall() {
    // the server waits 0.7 s, sends the header of a 64 KB ServerHello and then goes silent. Under a 1 s timeout the Python's single deadline
    // ends it at about 1.0 s; a read that was armed with the whole timeout again when it started at 0.7 s would run to about 1.7 s. The Rust re-arms the read
    // with what is LEFT once less than half of the time remains, so it ends with the Python's deadline (the audit's F2, the tight half).
    // The quickest of three decides: a busy box can delay one run, and a read armed with the whole timeout takes 1.7 s every time.
    let attempt = || {
        let server = Server::start(|mut conn| {
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            std::thread::sleep(Duration::from_millis(700));
            let _ = conn.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0xFF, 0xFF]);
            std::thread::sleep(Duration::from_secs(6));
        });
        let url = format!("https://127.0.0.1:{}/", server.port);
        let (pf, took) = check_within(url.clone(), Duration::from_secs(1), Duration::from_secs(12)).expect("bounded");
        assert!(!pf.ok);
        let reason = pf.reason.clone().unwrap_or_default();
        assert!(reason.contains("The handshake operation timed out"), "{reason}");
        (server, url, reason, took)
    };
    const LIMIT: Duration = Duration::from_millis(1350);
    let (mut server, mut url, mut reason, mut took) = attempt();
    for _ in 0..2 {
        if took < LIMIT {
            break;
        }
        (server, url, reason, took) = attempt();
    }
    assert!(took < LIMIT, "cut at the deadline (about 1.0 s), not a whole timeout after the stall began (about 1.7 s): {took:?}");
    let (py_ok, py_reason) = python_check(&url, 1.0, Duration::from_secs(15));
    assert!(!py_ok);
    assert_eq!(reason.replace(&server.port.to_string(), "PORT"), py_reason.replace(&server.port.to_string(), "PORT"));
}

#[test]
fn an_answer_whose_second_piece_is_late_is_a_timeout_as_in_the_python() {
    // each READ keeps the probe's own bound: the status line's second piece arrives 1.6 s after the first under a 1 s timeout, so the read that waits for it
    // times out (the Python's `socket.timeout`), well inside the answer's overall allowance of three times the timeout
    let server = Server::start(|mut conn| {
        let mut buf = [0u8; 4096];
        let _ = conn.read(&mut buf);
        let _ = conn.write_all(b"HTTP/1.1 20");
        std::thread::sleep(Duration::from_millis(1600));
        let _ = conn.write_all(b"0 OK\r\nContent-Length: 0\r\n\r\n");
    });
    let url = format!("http://127.0.0.1:{}/", server.port);
    let (pf, took) = check_within(url.clone(), Duration::from_secs(1), Duration::from_secs(12)).expect("answers");
    assert!(!pf.ok, "a read that waits longer than the timeout is a timeout: {:?}", pf.reason);
    assert!(took < Duration::from_millis(1500), "{took:?}");
    let (py_ok, py_reason) = python_check(&url, 1.0, Duration::from_secs(15));
    assert!(!py_ok, "the oracle times out on the same server: {py_reason}");
    assert_eq!(pf.reason.clone().unwrap_or_default().replace(&server.port.to_string(), "PORT"), py_reason.replace(&server.port.to_string(), "PORT"));
}

/// A scratch directory holding one self-signed certificate for `localhost` (made by the `openssl` tool, which these tests REQUIRE: a TLS test that did not make
/// its certificate has proved nothing), removed on drop.
struct Cert {
    dir: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

impl Cert {
    fn make() -> Cert {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("iris-deadline-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("c.pem"), dir.join("c.key"));
        let out = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .expect("`openssl` must run: this test never skips");
        assert!(out.status.success(), "openssl req failed: {}", String::from_utf8_lossy(&out.stderr));
        Cert { dir, cert, key }
    }
}

impl Drop for Cert {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A TLS server on loopback: each connection completes the handshake, reads the request, and is handed (the TLS state, the socket) to `answer`.
fn tls_server(c: &Cert, answer: impl Fn(&mut rustls::ServerConnection, &mut std::net::TcpStream) + Send + Sync + 'static) -> Server {
    let chain = CertificateDer::pem_file_iter(&c.cert).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_file(&c.key).unwrap();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    );
    Server::start(move |mut tcp| {
        let Ok(mut conn) = rustls::ServerConnection::new(config.clone()) else { return };
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 1024];
        if rustls::Stream::new(&mut conn, &mut tcp).read(&mut buf).is_err() {
            return;
        }
        answer(&mut conn, &mut tcp);
    })
}

/// Queue `plain` on the server's TLS state and return the encrypted bytes it would put on the wire.
fn encrypted(conn: &mut rustls::ServerConnection, plain: &[u8]) -> Vec<u8> {
    conn.writer().write_all(plain).unwrap();
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).unwrap();
    }
    out
}

fn probe_tls(c: &Cert, port: u16, timeout: Duration, give_up: Duration) -> Result<(Preflight, Duration), String> {
    let (cert, url) = (c.cert.clone(), format!("https://localhost:{port}/"));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let t = Instant::now();
        let out = preflight::check_sandbox(&url, timeout, &SandboxPin { name: "deadline", connect: IpAddr::V4(Ipv4Addr::LOCALHOST), ca_file: &cert });
        let _ = tx.send((out, t.elapsed()));
    });
    match rx.recv_timeout(give_up) {
        Ok((Ok(pf), took)) => Ok((pf, took)),
        Ok((Err(e), _)) => Err(format!("ValueError: {}", e.0)),
        Err(_) => Err(format!("the probe was still running after {give_up:?}")),
    }
}

#[test]
fn an_encrypted_answer_dripped_a_byte_at_a_time_ends_at_the_overall_deadline_in_the_pythons_words() {
    // round 4 (review): after a NORMAL handshake the answer is one TLS record sent a byte per 0.3 s. One `read` on the TLS stream keeps reading the socket until a
    // whole record has arrived, and each socket read was armed with the probe's timeout again, so the probe ran as long as the bytes kept coming (78.6 s in the
    // measurement, the Python's 1.04 s). Every socket read the TLS layer makes is now bounded by the answer's overall allowance, three times the timeout.
    let c = Cert::make();
    let server = tls_server(&c, |conn, tcp| {
        let record = encrypted(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        for b in record {
            if tcp.write_all(&[b]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    });
    let (pf, took) = probe_tls(&c, server.port, Duration::from_secs(1), Duration::from_secs(30)).expect("the encrypted answer is bounded as a whole");
    assert!(!pf.ok, "an answer that never completes is not a pass: {:?}", pf.reason);
    let reason = pf.reason.clone().unwrap_or_default();
    assert!(reason.contains("TimeoutError: The read operation timed out"), "{reason}");
    assert!(took >= Duration::from_millis(2500) && took < Duration::from_millis(4500), "three times the probe's timeout (3 s), not the length of the drip: {took:?}");
    let (py_ok, py_reason) = python_check_env(&format!("https://localhost:{}/", server.port), 1.0, Duration::from_secs(15), &[("SSL_CERT_FILE", &c.cert)]);
    assert!(!py_ok, "the oracle gives up on the same server: {py_reason}");
    assert!(py_reason.contains("The read operation timed out"), "{py_reason}");
    assert!(reason.contains(py_reason.split(": ").last().unwrap()), "the Rust says what the Python says: {reason} / {py_reason}");
}

#[test]
fn a_slow_https_server_whose_answer_is_in_one_piece_is_judged_as_before() {
    // the control: the whole encrypted answer arrives 1.3 s after the request under a 2 s timeout, every read inside its bound, so the Python takes it and so does the Rust
    let c = Cert::make();
    let server = tls_server(&c, |conn, tcp| {
        std::thread::sleep(Duration::from_millis(1300));
        let record = encrypted(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let _ = tcp.write_all(&record);
    });
    let (pf, took) = probe_tls(&c, server.port, Duration::from_secs(2), Duration::from_secs(30)).expect("answers");
    assert!(pf.ok && pf.status == Some(200), "{:?}", pf.reason);
    assert!(took >= Duration::from_millis(1200) && took < Duration::from_secs(4), "{took:?}");
    let (py_ok, py_reason) = python_check_env(&format!("https://localhost:{}/", server.port), 2.0, Duration::from_secs(15), &[("SSL_CERT_FILE", &c.cert)]);
    assert!(py_ok, "the oracle takes the same server: {py_reason}");
}
