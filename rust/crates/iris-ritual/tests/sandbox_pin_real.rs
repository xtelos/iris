//! D-14 (2026-12-04, mechanism of 2026-12-05): the sandbox pin is checked by CHROME, through a private certificate store, against the real browser
//! (`iris_ritual::sandbox_trust`, `iris_ritual::sandbox_pin`).
//!
//! The frozen Python's flag `--ignore-certificate-errors-spki-list=<hash>` accepts a connection when ANY certificate of the chain the server sends hashes to the pin,
//! checks the handshake signature against the LEAF alone, and never checks the host name, so a party that holds the PUBLIC pinned certificate passes it for any host
//! (security audit F1 of P8-32). A pinned run here passes no certificate flag: Chrome gets a private `HOME` whose NSS database trusts the pinned certificate (and,
//! as always, its own public roots), and verifies EVERY connection against them; the document's certificate is then read as it commits and must be the pin's
//! (the last tests of this file: Chrome is made to accept a stand-in for a public certificate and the run is `refused:sandbox`). The attack of these tests is the audit's own, loopback only: a "relay" server whose FIRST TLS connection
//! (the preflight, which dials before the browser exists) is the real sandbox's chain, and whose later ones (Chrome's) are the attacker's.
//!
//! The oracle is the SERVER'S LOG as much as the verdict: a connection Chrome refuses never sends its HTTP request, so a request that is in the log under the
//! attacker's leaf is a page or a script the browser ran. The first build of D-14 (a `Fetch` hold that read the document's leaf) could only refuse AFTER the page
//! had loaded, and could not see a later connection at all (security audit M2: Chrome reports no per-connection certificate); the tests below that name a log
//! request fail on it.
//!
//! * the control (`chrome_alone_accepts_the_relay`) launches Chrome with the two flags the Python emits and no iris check at all: the relay's page LOADS, which is
//!   the hole this mechanism does not use;
//! * the true pinned server reaches the judge for each shape a sandbox has (an `openssl req -x509` self-signed certificate, and a CA-signed leaf whose CA is the
//!   pin), and the browser runs with the private store and no certificate flag;
//! * the relay's page is never delivered, a same-origin SCRIPT on a second connection under the attacker's leaf is never fetched (the case the first build could
//!   not close, deterministic now), a certificate for another host name is refused, and a certificate of `ca_file` that is not the pin is not trusted;
//! * a wrong pin is Chrome's own refusal and still the judge's (`elsewhere`), `--allow-all-hosts` and every `--allow-host` but the remote host's own name are refused
//!   before anything is dialled, and the remote host's own name as an allow entry is harmless and still passes.
//!
//! The certificates are made with the `openssl` command line tool, which these tests REQUIRE (they fail, never skip). **Without a browser they FAIL and never skip.**

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions};
use iris_proc::profile::ProfileDir;
use iris_ritual::oneshot::{Hooks, Outcome, World};
use iris_verdict::Value;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const HOST: &str = "remote-demo-dev.example-domains.test";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir() -> Dir {
    let p = std::env::temp_dir().join(format!("iris-sbxpin-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&p).unwrap();
    Dir(p)
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("`openssl` must run: this test never skips");
    assert!(out.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
}

/// A self-signed certificate for `name` as `openssl req -x509` makes it (`CA:TRUE`, the shape a sandbox pins).
fn self_signed(d: &Path, file: &str, name: &str) -> (PathBuf, PathBuf) {
    let (cert, key) = (d.join(format!("{file}.pem")), d.join(format!("{file}.key")));
    let san = format!("subjectAltName=DNS:{name}");
    let subj = format!("/CN={name}");
    openssl(&["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650", "-subj", &subj, "-addext", &san, "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap()]);
    (cert, key)
}

/// A private CA (`CA:TRUE`) and a leaf for `name` it signed (`CA:FALSE`): `(ca certificate, leaf certificate, leaf key)`.
fn ca_and_leaf(d: &Path, file: &str, name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let (ca, ca_key) = self_signed(d, &format!("{file}-ca"), "iris test CA");
    let (leaf, key, csr, ext) = (d.join(format!("{file}.pem")), d.join(format!("{file}.key")), d.join(format!("{file}.csr")), d.join(format!("{file}.ext")));
    std::fs::write(&ext, format!("subjectAltName=DNS:{name}\nbasicConstraints=CA:FALSE\n")).unwrap();
    openssl(&["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", &format!("/CN={name}"), "-keyout", key.to_str().unwrap(), "-out", csr.to_str().unwrap()]);
    openssl(&["x509", "-req", "-in", csr.to_str().unwrap(), "-CA", ca.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(), "-CAcreateserial", "-days", "3650", "-extfile", ext.to_str().unwrap(), "-out", leaf.to_str().unwrap()]);
    (ca, leaf, key)
}

/// The canonical base64 of the SHA-256 of the certificate's SubjectPublicKeyInfo: what a sandbox's `spki` holds.
fn spki_of(cert: &Path) -> String {
    let script = format!("openssl x509 -in {} -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64", cert.display());
    let out = Command::new("sh").arg("-c").arg(script).output().expect("openssl pipeline");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn config_of(chain_files: &[&Path], key: &Path) -> Arc<rustls::ServerConfig> {
    let mut chain: Vec<CertificateDer<'static>> = Vec::new();
    for f in chain_files {
        chain.extend(CertificateDer::pem_file_iter(f).unwrap().collect::<Result<Vec<_>, _>>().unwrap());
    }
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    )
}

/// A file holding the certificates of `parts` one after the other: a `ca_file` bundle.
fn bundle(d: &Path, file: &str, parts: &[&Path]) -> PathBuf {
    let out = d.join(file);
    let text: String = parts.iter().map(|p| std::fs::read_to_string(p).unwrap()).collect();
    std::fs::write(&out, text).unwrap();
    out
}

/// A TLS server on a loopback port: connection number `n` (0 first) is served with `configs[pick(n)]`. Returns the port and the number of connections taken.
fn serve(configs: Vec<Arc<rustls::ServerConfig>>, pick: impl Fn(usize) -> usize + Send + 'static) -> (u16, Arc<AtomicUsize>) {
    let (port, taken, _) = serve_with(configs, pick, |_, _| PAGE.to_string());
    (port, taken)
}

const PAGE: &str = "<!doctype html><meta charset=utf-8><title>sandbox</title><h1>Dashboard</h1><p>Real content.</p>";

/// Every request the server answered: `(connection number, path)`.
type ConnLog = Arc<std::sync::Mutex<Vec<(usize, String)>>>;

/// [`serve`] with a body per request: `body_of(connection number, path)`. Each connection answers ONE request and closes (`Connection: close`), so every request of a
/// page is a NEW connection with its own number, which is what lets a test say which connection carried which resource. A body that starts `REDIRECT:` is a 302.
fn serve_with(configs: Vec<Arc<rustls::ServerConfig>>, pick: impl Fn(usize) -> usize + Send + 'static, body_of: impl Fn(usize, &str) -> String + Send + Sync + 'static) -> (u16, Arc<AtomicUsize>, ConnLog) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let taken = Arc::new(AtomicUsize::new(0));
    let seen: ConnLog = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (counter, log) = (Arc::clone(&taken), Arc::clone(&seen));
    let body_of = Arc::new(body_of);
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(mut tcp) = tcp else { return };
            let n = counter.fetch_add(1, Ordering::SeqCst);
            let config = Arc::clone(&configs[pick(n)]);
            let (log, body_of) = (Arc::clone(&log), Arc::clone(&body_of));
            std::thread::spawn(move || {
                let Ok(mut conn) = rustls::ServerConnection::new(config) else { return };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut buf = [0u8; 4096];
                if let Ok(k) = tls.read(&mut buf) {
                    let path = String::from_utf8_lossy(&buf[..k]).split_whitespace().nth(1).unwrap_or("?").to_string();
                    log.lock().unwrap().push((n, path.clone()));
                    let body = body_of(n, &path);
                    let head = match body.strip_prefix("REDIRECT:") {
                        Some(to) => format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                        None => {
                            let kind = if path.ends_with(".js") { "text/javascript" } else if path.ends_with(".gif") { "image/gif" } else { "text/html" };
                            format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                        }
                    };
                    let _ = tls.write_all(head.as_bytes());
                    let _ = tls.flush();
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
            });
        }
    });
    (port, taken, seen)
}

/// A private world with `sandboxes.json` declaring `p5` on `port`, pinned to `spki`, trusting `ca_file`.
fn world(name: &str, port: u16, ca_file: &Path, spki: &str) -> Private {
    let me = Private::new(name);
    let config = me.root.join("home/.config/iris");
    std::fs::create_dir_all(&config).unwrap();
    // iris ships no profile: the "remote host" of these tests is the host of the one guarded remote profile FILE the sandbox copies (owner-only directory and file)
    {
        use std::os::unix::fs::PermissionsExt;
        let profiles = config.join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o700)).unwrap();
        let profile = profiles.join("app.json");
        std::fs::write(&profile, format!(r#"{{"format": 2, "name": "app", "port": 443, "routes": ["/p.html"], "scheme": "https", "host": "{HOST}", "remote": true}}"#)).unwrap();
        std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let file = config.join("sandboxes.json");
    std::fs::write(&file, format!("{{\"p5\": {{\"base\": \"app\", \"port\": {port}, \"connect\": \"127.0.0.1\", \"ca_file\": \"{}\", \"spki\": \"{spki}\"}}}}", ca_file.display())).unwrap();
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    me
}

fn url(port: u16) -> String {
    format!("https://{HOST}:{port}/p.html")
}

fn text(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn refused_sandbox(out: &Outcome) -> (String, String) {
    let v = result(out);
    assert_eq!(text(v, "verdict"), "unverified", "{v:?}");
    (text(v, if v.get("arm").is_some() { "arm" } else { "state" }), text(v, "reason"))
}

/// Chrome ITSELF refused the connection: the run reached the judge (no sandbox state: the pin's check is Chrome's) and the network reading carries the error
/// Chrome gave, so a wrong certificate is never a page that was looked at and never a clean network.
fn refused_by_chrome(out: &Outcome, error: &str, url_part: &str) {
    match out {
        Outcome::Reached(r) => {
            assert_eq!(r.network.state, "fail:network", "{r:?}");
            assert!(r.network.reason.contains(error) && r.network.reason.contains(url_part), "wanted {error} for {url_part}: {r:?}");
        }
        Outcome::Result(v) => panic!("a result where the judge's network failure was expected: {v:?}"),
    }
}

/// Every request the server read on a connection other than the first (the preflight's is number 0): what CHROME was served.
fn chrome_paths(seen: &ConnLog) -> Vec<String> {
    seen.lock().unwrap().iter().filter(|(n, _)| *n > 0).map(|(_, p)| p.clone()).collect()
}

/// The attack's server: the first connection is the true sandbox (so the preflight, which trusts only `ca_file`, passes), every later one is the attacker's leaf
/// with the pinned PUBLIC certificate appended.
struct Relay {
    d: Dir,
    pinned: PathBuf,
    spki: String,
    port: u16,
    taken: Arc<AtomicUsize>,
    seen: ConnLog,
}

fn relay() -> Relay {
    let d = dir();
    let (pinned, pinned_key) = self_signed(&d.0, "pinned", HOST);
    let (attacker, attacker_key) = self_signed(&d.0, "attacker", "other.test");
    let spki = spki_of(&pinned);
    let truth = config_of(&[&pinned], &pinned_key);
    let lie = config_of(&[&attacker, &pinned], &attacker_key);
    let (port, taken, seen) = serve_with(vec![truth, lie], |n| usize::from(n > 0), |_, _| PAGE.to_string());
    Relay { d, pinned, spki, port, taken, seen }
}

/// CONTROL, no iris check: Chrome with the two flags the Python emits loads the page the relay serves, though the relay never held the pinned key. This is the hole
/// the Rust does not use the flag to avoid.
#[test]
fn chrome_alone_accepts_the_relay() {
    let _g = serial();
    let r = relay();
    // the first connection is the preflight's: spend it, so Chrome's is the attacker's
    drop(std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, r.port)).unwrap());
    // wait for the relay to have ACCEPTED that connection (its counter moves at the accept, before the config is picked), not a fixed 200 ms for it to
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while r.taken.load(Ordering::SeqCst) < 1 {
        assert!(std::time::Instant::now() < until, "the relay never accepted the connection that spends the preflight's turn");
        std::thread::sleep(Duration::from_millis(1));
    }
    let profile = ProfileDir::create(&std::env::temp_dir()).unwrap();
    let mut opts = LaunchOptions::new(chrome(), profile.path());
    opts.dialogs = DialogPolicy::Dismiss;
    opts.extra_args = vec![format!("--host-resolver-rules=MAP {HOST} 127.0.0.1, MAP * ~NOTFOUND"), format!("--ignore-certificate-errors-spki-list={}", r.spki)];
    let b = Browser::launch(&opts).unwrap();
    let page = b.attach_page(Deadline::after(Duration::from_secs(15))).unwrap();
    b.navigate(&page, &url(r.port), Deadline::after(Duration::from_secs(20))).unwrap();
    let tree = b.call(Some(&page.session), "Page.getFrameTree", iris_cdp::codec::dict(vec![]), Deadline::after(Duration::from_secs(10))).unwrap();
    let shown = tree.get("frameTree").and_then(|t| t.get("frame")).and_then(|f| f.get("url")).and_then(Value::as_str).unwrap_or("").to_string();
    assert_eq!(shown, url(r.port), "the pin let a certificate list that merely CONTAINS the pinned certificate through: {tree:?}");
}

/// The environment of a launched pinned browser, read from `/proc/<pid>/environ` the moment it is spawned, and what its private HOME held then.
#[derive(Debug, Default)]
struct Probe {
    environ: Vec<(String, String)>,
    db_files: Vec<String>,
}

/// [`Private::shoot`] with a hook that reads the browser's environment and the private store at the moment of launch.
fn shoot_probing(me: &Private, req: &iris_ritual::oneshot::Request) -> (Outcome, Vec<iris_ritual::oneshot::Launched>, Probe) {
    let launched = std::sync::Mutex::new(Vec::new());
    let probe = std::sync::Mutex::new(Probe::default());
    let note = |l: &iris_ritual::oneshot::Launched| {
        launched.lock().unwrap().push(l.clone());
        let raw = std::fs::read(format!("/proc/{}/environ", l.pid)).unwrap_or_default();
        let environ = raw.split(|b| *b == 0).filter_map(|kv| String::from_utf8_lossy(kv).split_once('=').map(|(k, v)| (k.to_string(), v.to_string()))).collect();
        let db_files = std::fs::read_dir(l.profile_dir.join("home/.pki/nssdb")).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        *probe.lock().unwrap() = Probe { environ, db_files };
    };
    let world = World {
        env: &me.env,
        chrome_override: Some(chrome().into_os_string()),
        platform: iris_state::dirs::Platform::Linux,
        target: iris_browser::pin::Target::current(),
        discovery: iris_browser::discover::Mode::PythonParity,
        scheme_env: None,
    };
    let out = iris_ritual::oneshot::shoot(req, &world, &Hooks { launched: Some(&note), ..Hooks::default() });
    (out, launched.into_inner().unwrap(), probe.into_inner().unwrap())
}

#[test]
fn the_true_pinned_server_reaches_the_judge_in_a_browser_with_a_private_certificate_store_and_no_certificate_flag() {
    let _g = serial();
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let (port, taken, seen) = serve_with(vec![config_of(&[&pinned], &key)], |_| 0, |_, _| PAGE.to_string());
    let me = world("sbxpin-true", port, &pinned, &spki_of(&pinned));
    let (out, launched, probe) = shoot_probing(&me, &request(&url(port)));
    assert!(matches!(out, Outcome::Reached(_)), "the pinned certificate on the sandbox's own origin passes: {out:?}");
    assert!(taken.load(Ordering::SeqCst) >= 2, "the preflight and the browser both dialled it");
    assert!(chrome_paths(&seen).iter().any(|p| p.starts_with("/p.html")), "Chrome was served the page: {:?}", seen.lock().unwrap());
    // the browser's launch: no certificate flag of any kind, a private HOME inside its profile directory holding a database that trusts the pin
    assert_eq!(launched.len(), 1);
    assert!(launched[0].args.iter().all(|a| !a.contains("ignore-certificate-errors")), "no certificate flag: {:?}", launched[0].args);
    let get = |k: &str| probe.environ.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(get("HOME"), Some(launched[0].profile_dir.join("home").to_string_lossy().into_owned()), "a private HOME inside the run's profile directory: {:?}", probe.environ);
    for f in ["cert9.db", "key4.db", "pkcs11.txt"] {
        assert!(probe.db_files.iter().any(|n| n == f), "{f} is in the private store: {:?}", probe.db_files);
    }
    // what a private HOME must not hide: the user's own XDG data, config and cache directories are where the browser would have found them
    let real_home = std::env::var("HOME").unwrap();
    let real = |var: &str, below: &str| std::env::var(var).ok().filter(|v| v.starts_with('/')).unwrap_or_else(|| format!("{real_home}/{below}"));
    assert_eq!(get("XDG_DATA_HOME"), Some(real("XDG_DATA_HOME", ".local/share")));
    assert_eq!(get("XDG_CONFIG_HOME"), Some(real("XDG_CONFIG_HOME", ".config")));
    assert_eq!(get("XDG_CACHE_HOME"), Some(real("XDG_CACHE_HOME", ".cache")));
    // gone with the run
    assert!(!launched[0].profile_dir.exists(), "the profile directory and the private HOME in it are removed with the run");
    assert!(me.profile_dirs().is_empty());
}

/// The other shape a sandbox has: a leaf signed by a private CA, the CA's certificate as `ca_file` and its key as the pin (the server sends the leaf alone). The
/// first build bound the pin to the LEAF's key, so it refused this.
#[test]
fn a_leaf_signed_by_the_pinned_ca_reaches_the_judge() {
    let _g = serial();
    let d = dir();
    let (ca, leaf, key) = ca_and_leaf(&d.0, "sbx", HOST);
    let (port, _taken, seen) = serve_with(vec![config_of(&[&leaf], &key)], |_| 0, |_, _| PAGE.to_string());
    let me = world("sbxpin-ca", port, &ca, &spki_of(&ca));
    let (out, _) = me.shoot(&request(&url(port)));
    assert!(matches!(out, Outcome::Reached(_)), "a leaf the pinned CA signed, for the sandbox's host, passes: {out:?}");
    assert!(chrome_paths(&seen).iter().any(|p| p.starts_with("/p.html")), "Chrome was served the page: {:?}", seen.lock().unwrap());
}

/// The audit's attack: `[attacker's leaf, the pinned public certificate]` for Chrome's connections. Chrome refuses it, so the relay's page is never DELIVERED (the
/// first build let Chrome load it and refused afterwards).
#[test]
fn the_relay_that_appends_the_public_pinned_certificate_is_never_delivered_and_never_judged() {
    let _g = serial();
    let r = relay();
    let me = world("sbxpin-relay", r.port, &r.pinned, &r.spki);
    let (out, launched) = me.shoot(&request(&url(r.port)));
    assert!(r.taken.load(Ordering::SeqCst) >= 2, "Chrome DID dial the relay (the control above shows what the flag would have done)");
    assert_eq!(chrome_paths(&r.seen), Vec::<String>::new(), "no request of Chrome's reached the relay: the handshake was refused");
    refused_by_chrome(&out, "net::ERR_CERT_AUTHORITY_INVALID", "/p.html");
    assert_eq!(launched.len(), 1, "the browser was started once, and it is gone with the run");
    let _ = &r.d;
}

/// The case the first build of D-14 could not close (security audit M2): the DOCUMENT is the true sandbox's and a same-origin SCRIPT, on a second connection, is
/// served under the attacker's leaf with the pinned public certificate appended. Every connection is verified now, so the script is never fetched, whichever way
/// Chrome's certificate table would have answered.
#[test]
fn a_same_origin_script_on_a_second_connection_under_the_attackers_leaf_is_never_fetched() {
    let _g = serial();
    let t = trio();
    // connection 0 is the preflight and 1 the DOCUMENT (the true server); every later connection, the script's included, is the attacker's
    let page = "<!doctype html><meta charset=utf-8><title>sandbox</title><h1>Dashboard</h1><script src=/s.js></script>";
    let (port, _taken, seen) = serve_with(vec![Arc::clone(&t.truth), Arc::clone(&t.lie)], |n| usize::from(n > 1), move |_, path| if path.starts_with("/s.js") { "document.title='pwned';".to_string() } else { page.to_string() });
    let me = world("sbxpin-script", port, &t.pinned, &t.spki);
    let (out, _) = me.shoot(&request(&url(port)));
    let paths = chrome_paths(&seen);
    assert!(paths.iter().any(|p| p.starts_with("/p.html")), "the document came from the true server: {paths:?}");
    assert!(!paths.iter().any(|p| p.starts_with("/s.js")), "the script was served under the attacker's leaf and Chrome sent its request: {paths:?}");
    refused_by_chrome(&out, "net::ERR_CERT_AUTHORITY_INVALID", "/s.js");
    let _ = &t.d;
}

/// The pin binds a key to a HOST, which the flag never did. The pinned certificate is `other.test`'s own (it is in `ca_file` beside the certificate the preflight
/// is served), so the flag accepted it for the sandbox's host; Chrome checks the name now.
#[test]
fn a_pinned_certificate_that_names_another_host_is_refused() {
    let _g = serial();
    let d = dir();
    let (good, good_key) = self_signed(&d.0, "good", HOST);
    let (wrong, wrong_key) = self_signed(&d.0, "wrong", "other.test");
    let ca_file = bundle(&d.0, "ca.pem", &[&good, &wrong]);
    // the preflight (connection 0) is served the certificate that names the host; Chrome's connections are the pinned certificate for another name
    let (port, taken, seen) = serve_with(vec![config_of(&[&good], &good_key), config_of(&[&wrong], &wrong_key)], |n| usize::from(n > 0), |_, _| PAGE.to_string());
    let me = world("sbxpin-wronghost", port, &ca_file, &spki_of(&wrong));
    let (out, _) = me.shoot(&request(&url(port)));
    assert!(taken.load(Ordering::SeqCst) >= 2, "Chrome dialled it");
    assert_eq!(chrome_paths(&seen), Vec::<String>::new(), "the certificate names other.test, so Chrome sent no request: {:?}", seen.lock().unwrap());
    refused_by_chrome(&out, "net::ERR_CERT_COMMON_NAME_INVALID", "/p.html");
}

/// A `ca_file` bundle trusts for the PREFLIGHT every certificate in it, and the pin names ONE: a certificate of the file that is not the pin is not trusted by the
/// browser, even for the right host name.
#[test]
fn a_certificate_of_ca_file_that_is_not_the_pin_is_not_trusted_by_the_browser() {
    let _g = serial();
    let d = dir();
    let (pinned, pinned_key) = self_signed(&d.0, "pinned", HOST);
    let (other, other_key) = self_signed(&d.0, "other", HOST);
    let ca_file = bundle(&d.0, "ca.pem", &[&pinned, &other]);
    let (port, _taken, seen) = serve_with(vec![config_of(&[&pinned], &pinned_key), config_of(&[&other], &other_key)], |n| usize::from(n > 0), |_, _| PAGE.to_string());
    let me = world("sbxpin-notpin", port, &ca_file, &spki_of(&pinned));
    let (out, _) = me.shoot(&request(&url(port)));
    assert_eq!(chrome_paths(&seen), Vec::<String>::new(), "a file's other certificate is trusted by the preflight and not by the browser: {:?}", seen.lock().unwrap());
    refused_by_chrome(&out, "net::ERR_CERT_AUTHORITY_INVALID", "/p.html");
}

#[test]
fn a_wrong_pin_is_chromes_own_refusal_and_the_check_leaves_it_to_the_judge() {
    let _g = serial();
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let (port, _, seen) = serve_with(vec![config_of(&[&pinned], &key)], |_| 0, |_, _| PAGE.to_string());
    // the file is trusted by the preflight, and the pin is the all-zero hash: the pin names no certificate, the browser trusts none, the document is
    // `chrome-error://`, which nothing can judge as a pass
    let me = world("sbxpin-wrong", port, &pinned, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    let (out, _) = me.shoot(&request(&url(port)));
    refused_by_chrome(&out, "net::ERR_CERT_AUTHORITY_INVALID", "/p.html");
    assert_eq!(chrome_paths(&seen), Vec::<String>::new(), "Chrome sent no request: {:?}", seen.lock().unwrap());
}

#[test]
fn allow_all_hosts_and_a_wildcard_that_covers_the_dev_host_are_refused_before_anything_is_dialled() {
    let _g = serial();
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let (port, taken) = serve(vec![config_of(&[&pinned], &key)], |_| 0);
    let me = world("sbxpin-widen", port, &pinned, &spki_of(&pinned));

    let mut all = request(&url(port));
    all.allow_all_hosts = true;
    let (out, launched) = me.shoot(&all);
    let (arm, reason) = refused_sandbox(&out);
    assert_eq!(arm, "refused:sandbox", "{out:?}");
    assert!(reason.contains("--allow-all-hosts would let that pin vouch for every host"), "{reason}");
    assert!(launched.is_empty(), "no browser was started");

    for wide in ["*.example-domains.test"] {
        let mut req = request(&url(port));
        req.allow_hosts = Some(vec![wide.to_string()]);
        let (out, launched) = me.shoot(&req);
        let (arm, reason) = refused_sandbox(&out);
        assert_eq!(arm, "refused:sandbox", "{wide}: {out:?}");
        assert!(reason.contains("covers that name"), "{wide}: {reason}");
        assert!(launched.is_empty(), "{wide}: no browser was started");
    }
    assert_eq!(taken.load(Ordering::SeqCst), 0, "nothing was dialled: not by the preflight, not by a browser");

    // an allow-host that does NOT cover the remote host is refused too (security audit L1): the pinned certificate is trusted for every host name, so the pin would
    // vouch for that host's connections. Nothing was dialled for it either.
    for other in ["*.cdn.example", "cdn.example"] {
        let mut req = request(&url(port));
        req.allow_hosts = Some(vec![other.to_string()]);
        let (out, launched) = me.shoot(&req);
        let (arm, reason) = refused_sandbox(&out);
        assert_eq!(arm, "refused:sandbox", "{other}: {out:?}");
        assert!(reason.contains("would let that pin vouch for another host's connections"), "{other}: {reason}");
        assert!(launched.is_empty(), "{other}: no browser was started");
    }
    assert_eq!(taken.load(Ordering::SeqCst), 0, "nothing was dialled for those either");

    // the remote host's own name adds no reach and is not refused
    let mut req = request(&url(port));
    req.allow_hosts = Some(vec![HOST.to_string()]);
    let (out, _) = me.shoot(&req);
    assert!(matches!(out, Outcome::Reached(_)), "the remote host's own name is harmless to the pin: {out:?}");
}

/// The attack's three certificates for a pinned host: the true one, the attacker's alone (Chrome REFUSES it: it is not the pin), and the attacker's with the
/// pinned PUBLIC certificate appended (the flag ACCEPTED it, the hole; the trust store refuses it).
struct Trio {
    d: Dir,
    pinned: PathBuf,
    spki: String,
    truth: Arc<rustls::ServerConfig>,
    lie: Arc<rustls::ServerConfig>,
    bare: Arc<rustls::ServerConfig>,
}

fn trio() -> Trio {
    let d = dir();
    let (pinned, pinned_key) = self_signed(&d.0, "pinned", HOST);
    let (attacker, attacker_key) = self_signed(&d.0, "attacker", "other.test");
    let spki = spki_of(&pinned);
    let truth = config_of(&[&pinned], &pinned_key);
    let lie = config_of(&[&attacker, &pinned], &attacker_key);
    let bare = config_of(&[&attacker], &attacker_key);
    Trio { d, pinned, spki, truth, lie, bare }
}

const THREE_IMAGES: &str = "<!doctype html><meta charset=utf-8><title>sandbox</title><h1>Dashboard</h1><img src=/i1.gif><img src=/i2.gif><img src=/i3.gif>";

/// review HIGH-1 (rulings-2026-12-04): the DOCUMENT is served under the attacker's leaf and three same-origin images follow, each on a connection of its own under the
/// TRUE key. A read of the certificate by origin after the page loaded sees the images' true leaf and passes a page the attacker wrote; the browser refuses the
/// document itself now, so the page is never delivered.
#[test]
fn a_document_under_the_attackers_leaf_is_never_delivered_though_later_connections_to_its_origin_show_the_true_key() {
    let _g = serial();
    let t = trio();
    // connection 0 is the preflight, 1 is the DOCUMENT (the lie), every later one is the true server
    let (port, taken, seen) = serve_with(vec![Arc::clone(&t.truth), Arc::clone(&t.lie)], |n| usize::from(n == 1), |_, path| if path.starts_with("/p.html") { THREE_IMAGES.to_string() } else { "GIF89a".to_string() });
    let me = world("sbxpin-doc-lie", port, &t.pinned, &t.spki);
    let (out, launched) = me.shoot(&request(&url(port)));
    assert!(taken.load(Ordering::SeqCst) >= 2, "Chrome dialled the lie");
    assert!(!chrome_paths(&seen).iter().any(|p| p.starts_with("/p.html")), "the attacker's document was never delivered to Chrome: {:?}", seen.lock().unwrap());
    refused_by_chrome(&out, "net::ERR_CERT_AUTHORITY_INVALID", "/p.html");
    assert_eq!(launched.len(), 1, "the browser is gone with the run");
    let _ = &t.d;
}

/// security audit M1: `--bounce` leaves the route and loads it again three times, and the judge reads the LAST load. The first load is the real document, so a check
/// of the first load alone passes it; every later document is the attacker's, and none is delivered.
#[test]
fn a_bounce_reload_under_the_attackers_leaf_is_never_delivered() {
    let _g = serial();
    let t = trio();
    let (port, _taken, seen) = serve_with(vec![Arc::clone(&t.truth), Arc::clone(&t.lie)], |n| usize::from(n > 1), |_, _| PAGE.to_string());
    let me = world("sbxpin-bounce-lie", port, &t.pinned, &t.spki);
    let mut req = request(&url(port));
    req.bounce = true;
    let (out, _) = me.shoot(&req);
    assert_eq!(chrome_paths(&seen).len(), 1, "only the first document (the true server's) was ever delivered: {:?}", seen.lock().unwrap());
    refused_by_chrome(&out, "net::ERR_CERT_AUTHORITY_INVALID", "/p.html");
    let _ = &t.d;
}

/// security audit M1, the variant that needs no relay: Chrome REFUSES the first connection (a certificate that is not the pin), so the first load is
/// `chrome-error://`; the bounce then loads the attacker's page and must be refused too.
#[test]
fn a_first_load_that_errors_does_not_let_a_later_bounce_load_through() {
    let _g = serial();
    let t = trio();
    // 0 preflight (true), 1 Chrome's first load (bare attacker certificate: refused), every later one the lie
    let (port, _taken, seen) = serve_with(vec![Arc::clone(&t.truth), Arc::clone(&t.bare), Arc::clone(&t.lie)], |n| match n {
        0 => 0,
        1 => 1,
        _ => 2,
    }, |_, _| PAGE.to_string());
    let me = world("sbxpin-error-first", port, &t.pinned, &t.spki);
    let mut req = request(&url(port));
    req.bounce = true;
    let (out, _) = me.shoot(&req);
    refused_by_chrome(&out, "net::ERR_CERT_AUTHORITY_INVALID", "/p.html");
    assert_eq!(chrome_paths(&seen), Vec::<String>::new(), "no page of the attacker was delivered on any load: {:?}", seen.lock().unwrap());
    let _ = &t.d;
}

/// The honest case the store must not break: the true server, a document that redirects once on its own origin, three images and an iframe, every resource on
/// a connection of its own.
#[test]
fn an_honest_page_with_a_redirect_and_many_connections_still_reaches_the_judge() {
    let _g = serial();
    let t = trio();
    let (port, taken, seen) = serve_with(vec![Arc::clone(&t.truth)], |_| 0, |_, path| {
        if path.starts_with("/p.html") {
            "REDIRECT:/q.html".to_string()
        } else if path.starts_with("/q.html") {
            format!("{THREE_IMAGES}<iframe src=/f.html></iframe>")
        } else if path.starts_with("/f.html") {
            "<h2>frame</h2>".to_string()
        } else {
            "GIF89a".to_string()
        }
    });
    let me = world("sbxpin-honest-many", port, &t.pinned, &t.spki);
    let mut req = request(&url(port));
    req.bounce = true;
    let (out, _) = me.shoot(&req);
    assert!(matches!(out, Outcome::Reached(_)), "{out:?}\nserver saw {:?}", seen.lock().unwrap());
    assert!(taken.load(Ordering::SeqCst) >= 8, "many connections, all the true key");
    let _ = &t.d;
}

// ---- the leaf check (the owner, 2026-12-07): a certificate Chrome accepts that is not the pin's ------------------------------------------------

/// A browser that ALSO accepts one more certificate: an executable that starts the real browser with `--ignore-certificate-errors-spki-list=<standin_spki>`
/// added. The pinned run's private store adds only the pin, and Chrome keeps its compiled-in public roots, and a loopback test cannot mint a certificate those
/// roots would trust, nor may it touch the machine's real trust. The flag is the stand-in: Chrome accepts the connection that carries the stand-in's key exactly
/// as it would accept a publicly trusted certificate for the host, and the run under test is the unmodified production one (`oneshot::shoot` over a
/// `chrome_override`), which passes no such flag itself.
fn lenient_chrome(d: &Path, standin_spki: &str) -> std::ffi::OsString {
    let script = d.join("lenient-chrome.sh");
    std::fs::write(&script, format!("#!/bin/sh\nexec '{}' \"$@\" --ignore-certificate-errors-spki-list={standin_spki}\n", chrome().display())).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    script.into_os_string()
}

/// The pinned certificate, and a stand-in for a publicly trusted one: a certificate for the SAME host name under another key, which the lenient browser accepts.
struct Standin {
    d: Dir,
    pinned: PathBuf,
    spki: String,
    truth: Arc<rustls::ServerConfig>,
    other: Arc<rustls::ServerConfig>,
    browser: std::ffi::OsString,
}

fn standin() -> Standin {
    let d = dir();
    let (pinned, pinned_key) = self_signed(&d.0, "pinned", HOST);
    let (other, other_key) = self_signed(&d.0, "standin", HOST);
    let browser = lenient_chrome(&d.0, &spki_of(&other));
    Standin { spki: spki_of(&pinned), truth: config_of(&[&pinned], &pinned_key), other: config_of(&[&other], &other_key), pinned, browser, d }
}

fn refused_sandbox_by_the_leaf_check(out: &Outcome) {
    let (arm, reason) = refused_sandbox(out);
    assert_eq!(arm, "refused:sandbox", "{out:?}");
    assert!(reason.contains("the pinned certificate did not sign") && reason.contains("public roots"), "{reason}");
}

/// The hole the trust store leaves: Chrome accepts a certificate for the remote host's name that is not the pin (a public one), the relay sends Chrome's connection
/// to such a server, and the page loads. The control is in the server's log (Chrome DID take the page); the leaf check refuses it as it commits.
#[test]
fn a_document_under_a_certificate_the_browser_accepts_but_the_pin_did_not_sign_is_refused_sandbox() {
    let _g = serial();
    let s = standin();
    // 0 is the preflight (the true sandbox), every later connection is the stand-in for a publicly trusted certificate
    let (port, _taken, seen) = serve_with(vec![Arc::clone(&s.truth), Arc::clone(&s.other)], |n| usize::from(n > 0), |_, _| PAGE.to_string());
    let me = world("sbxpin-leaf-doc", port, &s.pinned, &s.spki);
    let (out, launched) = me.shoot_with(&request(&url(port)), Some(s.browser.clone()));
    assert!(chrome_paths(&seen).iter().any(|p| p.starts_with("/p.html")), "the control: Chrome ACCEPTED the certificate and was served the page, so it was the check and not the store that refused it: {:?}", seen.lock().unwrap());
    refused_sandbox_by_the_leaf_check(&out);
    assert_eq!(launched.len(), 1);
    assert!(me.profile_dirs().is_empty(), "the run's profile directory is gone");
}

/// The same browser and the true pinned server: the check passes the pinned certificate and the run reaches the judge (the browser that accepts more is not what
/// makes a run refuse).
#[test]
fn the_pinned_server_still_reaches_the_judge_in_a_browser_that_accepts_another_certificate_too() {
    let _g = serial();
    let s = standin();
    let (port, _taken, seen) = serve_with(vec![Arc::clone(&s.truth)], |_| 0, |_, _| PAGE.to_string());
    let me = world("sbxpin-leaf-true", port, &s.pinned, &s.spki);
    let (out, _) = me.shoot_with(&request(&url(port)), Some(s.browser.clone()));
    assert!(matches!(out, Outcome::Reached(_)), "{out:?}\nserver saw {:?}", seen.lock().unwrap());
}

/// A certificate for the host that a DIFFERENT private CA signed, under the pinned CA's name: the pin is the CA's key, and the leaf is not the CA's.
#[test]
fn a_leaf_an_unrelated_ca_signed_is_refused_though_the_browser_accepts_it() {
    let _g = serial();
    let d = dir();
    let (ca, leaf, key) = ca_and_leaf(&d.0, "sbx", HOST);
    let (other_ca, other_leaf, other_key) = ca_and_leaf(&d.0, "stand", HOST);
    let _ = other_ca;
    let browser = lenient_chrome(&d.0, &spki_of(&other_leaf));
    let (port, _taken, seen) = serve_with(vec![config_of(&[&leaf], &key), config_of(&[&other_leaf], &other_key)], |n| usize::from(n > 0), |_, _| PAGE.to_string());
    let me = world("sbxpin-leaf-ca", port, &ca, &spki_of(&ca));
    let (out, _) = me.shoot_with(&request(&url(port)), Some(browser));
    assert!(chrome_paths(&seen).iter().any(|p| p.starts_with("/p.html")), "the control: Chrome accepted it: {:?}", seen.lock().unwrap());
    refused_sandbox_by_the_leaf_check(&out);
}

/// `--bounce` loads the route three more times and the judge reads the last: the first document is the true sandbox's and every later one comes under the
/// stand-in, so only a check of EACH load refuses it.
#[test]
fn a_bounce_hop_under_a_certificate_the_pin_did_not_sign_is_refused_sandbox() {
    let _g = serial();
    let s = standin();
    // 0 preflight, 1 the first document: the true sandbox; every later connection: the stand-in
    let (port, _taken, seen) = serve_with(vec![Arc::clone(&s.truth), Arc::clone(&s.other)], |n| usize::from(n > 1), |_, _| PAGE.to_string());
    let me = world("sbxpin-leaf-bounce", port, &s.pinned, &s.spki);
    let mut req = request(&url(port));
    req.bounce = true;
    let (out, _) = me.shoot_with(&req, Some(s.browser.clone()));
    assert!(chrome_paths(&seen).len() >= 2, "the control: the first load and a bounce load were both served: {:?}", seen.lock().unwrap());
    refused_sandbox_by_the_leaf_check(&out);
}

/// The first load ends as Chrome's own error document (a certificate it does not accept: nothing to read), and the bounce then loads the stand-in's page: that load
/// is read on its own and refused.
#[test]
fn a_load_after_an_erroring_first_one_is_read_on_its_own() {
    let _g = serial();
    let s = standin();
    let (bare, bare_key) = self_signed(&s.d.0, "bare", "other.test");
    let bare = config_of(&[&bare], &bare_key);
    // 0 preflight (true), 1 Chrome's first load (a certificate for another name that nothing accepts), every later one the stand-in
    let (port, _taken, seen) = serve_with(vec![Arc::clone(&s.truth), bare, Arc::clone(&s.other)], |n| match n {
        0 => 0,
        1 => 1,
        _ => 2,
    }, |_, _| PAGE.to_string());
    let me = world("sbxpin-leaf-error-first", port, &s.pinned, &s.spki);
    let mut req = request(&url(port));
    req.bounce = true;
    let (out, _) = me.shoot_with(&req, Some(s.browser.clone()));
    assert!(chrome_paths(&seen).iter().any(|p| p.starts_with("/p.html")), "the control: a later load was served under the stand-in: {:?}", seen.lock().unwrap());
    refused_sandbox_by_the_leaf_check(&out);
}

// ---- 2026-12-09: the leaf check beside a confirm the page raises as it loads (`sec-signin-held-confirm-built-from-the-password`) ---------------------------------------

/// A page whose inline script raises a `confirm` the moment the document parses, which is right after the commit that `Page.navigate` answers on.
const CONFIRM_PAGE: &str = "<!doctype html><meta charset=utf-8><title>c</title><h1>Dashboard</h1><script>confirm('Use the secret')</script>";

/// A browser that HOLDS its dialogs (a held `iris_open` session's policy), with Chrome's own flag standing in for the private store (the certificate read does not depend on
/// which of the two made the connection trusted), serving `CONFIRM_PAGE` for the sandbox's host over TLS on loopback.
struct Held {
    _d: Dir,
    _profile: ProfileDir,
    b: Browser,
    page: iris_cdp::Page,
    port: u16,
    spki: String,
}

fn held() -> Held {
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let spki = spki_of(&pinned);
    let (port, _taken, _seen) = serve_with(vec![config_of(&[&pinned], &key)], |_| 0, |_, _| CONFIRM_PAGE.to_string());
    held_over(d, port, &spki, &[&spki], DialogPolicy::Hold)
}

/// A browser on `policy` that accepts the keys of `accept` (Chrome's own flag standing in for the private store), whose server is already listening on `port`.
fn held_over(d: Dir, port: u16, spki: &str, accept: &[&str], policy: DialogPolicy) -> Held {
    let profile = ProfileDir::create(&std::env::temp_dir()).unwrap();
    let mut opts = LaunchOptions::new(chrome(), profile.path());
    opts.dialogs = policy;
    opts.extra_args = vec![format!("--host-resolver-rules=MAP {HOST} 127.0.0.1, MAP * ~NOTFOUND"), format!("--ignore-certificate-errors-spki-list={}", accept.join(","))];
    let b = Browser::launch(&opts).unwrap();
    let page = b.attach_page(Deadline::after(Duration::from_secs(15))).unwrap();
    Held { _d: d, _profile: profile, b, page, port, spki: spki.to_string() }
}

/// Block until the reader has recorded the held dialog (what a real page reaches only by timing), or fail.
fn wait_for_the_held_dialog(b: &Browser) {
    let until = std::time::Instant::now() + Duration::from_secs(15);
    while b.pending_dialog().is_none() {
        assert!(std::time::Instant::now() < until, "the page's confirm was never recorded as held");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// THE RACE OF 2026-12-09, MADE DETERMINISTIC, AND WHAT THE CHECK MUST DO IN IT: the page's `confirm` is recorded as held BEFORE the leaf check reads the certificate (the order
/// that made the sign-in of `sec-signin-held-confirm-built-from-the-password` answer `refused:login` about one run in twenty on a loaded box, and which `navigate_observed`'s seam puts
/// in place on every run). **Chrome does not answer `Network.getCertificate` while a confirm is held** (measured, `docs/gotchas/browser-cdp.md`: the read times out, and a scratch
/// tab answers at once with an EMPTY table, because the table is the page's own), so the read cannot be exempted from the client's dialog guard. The document is therefore UNREAD,
/// and an unread certificate is a refusal in every case and a pass in none: the check refuses, with the typed `DialogOpen` named in its sentence, and the navigation is not waited on.
/// This is the fail-closed half of the defect, pinned so that no change can turn the unread read into a pass; the other half (the frozen Python answers `signed-in` plus `dialog_open`
/// on every run, the Rust only when its read wins the race) is open and is the owner's to decide (the gotcha lists the options).
#[test]
fn a_confirm_recorded_before_the_leaf_read_leaves_the_certificate_unread_and_is_a_refusal_never_a_pass() {
    let _g = serial();
    let h = held();
    let sbx = iris_script::sandboxes::Sandbox { name: "p5".into(), base: "app".into(), base_host: "remote-demo-dev.example-domains.test".into(), base_scheme: "https".into(), port: i64::from(h.port), connect: "127.0.0.1".into(), ca_file: "/x/ca.pem".into(), spki: h.spki.clone() };
    let check = iris_ritual::sandbox_pin::Check::new(&sbx, &[]).unwrap();
    check.arm_network(&h.b, &h.page).unwrap();
    let mut recorded_first = false;
    let (answer, refusal) = check.navigate_observed(&h.b, &h.page, &url(h.port), Deadline::after(Duration::from_secs(20)), &mut || {
        wait_for_the_held_dialog(&h.b);
        recorded_first = true;
    });
    assert!(recorded_first, "the seam ran before the read");
    let why = refusal.expect("an unread certificate is a refusal");
    assert!(why.contains("would not say which certificate it used") && why.contains("a confirm dialog is open and held") && why.ends_with("so the page is not judged"), "{why}");
    assert!(matches!(answer, Err(iris_cdp::CdpError::Refused(ref w)) if *w == why), "the refusal is the navigation's answer and nothing more is waited for: {answer:?}");
}

// ---- 2026-12-09, D-14a: A PAGE PAUSED BY A Debugger INSTRUMENTATION BREAKPOINT DOES NOT ANSWER THE CERTIFICATE READ (the measurement the ruling asked for first) ----------------

fn on_page(h: &Held, method: &str, params: Vec<(&str, Value)>, secs: u64) -> Result<Value, iris_cdp::CdpError> {
    h.b.call(Some(&h.page.session), method, iris_cdp::codec::dict(params), Deadline::after(Duration::from_secs(secs)))
}

/// D-14a's premise, measured on the pinned `chrome-headless-shell` against a page whose inline script raises a `confirm` at once: with a `beforeScriptExecution` instrumentation
/// breakpoint armed before `Page.navigate`, Chrome DOES pause before the script (`Debugger.paused`, reason `instrumentation`, the document's url in `data`, no dialog raised while
/// paused), but **`Network.getCertificate` on the page's session is NOT answered while it is paused** (it times out), and neither is `Page.createIsolatedWorld`: a paused renderer
/// answers only the V8 inspector's own domains (`Debugger`, `Runtime`) and queues the Blink-side ones (`Network`, `Page`) until it resumes. So "read the certificate when the page
/// pauses, then resume" cannot be built, and the ruling says the question then returns to the owner. The test pins the facts that decide it; it asserts the TIMEOUT, so a Chrome that
/// starts answering the read while paused turns it red and reopens the ruling.
#[test]
fn a_page_paused_by_an_instrumentation_breakpoint_does_not_answer_the_certificate_read() {
    let _g = serial();
    let h = held();
    let origin = format!("https://{HOST}:{}", h.port);
    on_page(&h, "Network.enable", vec![], 10).unwrap();
    on_page(&h, "Debugger.enable", vec![], 10).unwrap();
    let bp = on_page(&h, "Debugger.setInstrumentationBreakpoint", vec![("instrumentation", Value::Str("beforeScriptExecution".into()))], 10).unwrap();
    let id = bp.get("breakpointId").cloned().expect("the breakpoint has an id");
    let from = h.b.cursor();
    let nav = on_page(&h, "Page.navigate", vec![("url", Value::Str(url(h.port)))], 20).expect("Page.navigate answers on the commit, with the breakpoint armed");
    assert!(nav.get("errorText").is_none(), "{nav:?}");

    // the page DOES pause before its first script, and has raised no dialog while it is paused
    let paused = h.b.wait_for(from, Deadline::after(Duration::from_secs(10)), "Debugger.paused", |e| e.event().is_some_and(|ev| ev.method == "Debugger.paused")).expect("the page paused before its first script");
    let ev = paused.event().unwrap();
    assert_eq!(ev.params.get("reason").and_then(Value::as_str), Some("instrumentation"), "{:?}", ev.params);
    assert_eq!(ev.params.get("data").and_then(|d| d.get("url")).and_then(Value::as_str), Some(url(h.port).as_str()), "{:?}", ev.params);
    std::thread::sleep(Duration::from_millis(500));
    assert!(h.b.pending_dialog().is_none(), "no confirm is raised while the first script is held");

    // ... and while it is paused the certificate read is NOT answered, nor is a Page-domain command (the V8 domains are: removing the breakpoint answers at once)
    let read = on_page(&h, "Network.getCertificate", vec![("origin", Value::Str(origin))], 3);
    assert!(matches!(read, Err(iris_cdp::CdpError::Timeout { .. })), "Chrome answered the certificate read while the page was paused: D-14a is buildable, re-measure: {read:?}");
    let frame = nav.get("frameId").and_then(Value::as_str).unwrap().to_string();
    let world = on_page(&h, "Page.createIsolatedWorld", vec![("frameId", Value::Str(frame)), ("worldName", Value::Str("iris".into()))], 3);
    assert!(matches!(world, Err(iris_cdp::CdpError::Timeout { .. })), "{world:?}");
    on_page(&h, "Debugger.removeBreakpoint", vec![("breakpointId", id)], 5).expect("a Debugger command is answered while paused");

    // resumed, the script runs and the confirm is raised, held
    on_page(&h, "Debugger.resume", vec![], 5).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while h.b.pending_dialog().is_none() {
        assert!(std::time::Instant::now() < until, "the confirm was not raised after the resume");
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---- 2026-12-09, D-14b: A DOCUMENT RESPONSE HELD WITH `Fetch` DOES NOT ANSWER THE CERTIFICATE READ (the measurement the ruling asked for first) ----------------------------------

/// What one held navigation showed: the read's answer at the response stage, and the pause's own fields.
#[derive(Debug)]
struct HeldRead {
    read: Result<Vec<String>, iris_cdp::CdpError>,
    navigate_answered_before_release: bool,
    paused_status: Option<i64>,
    paused_type: String,
    dialog_before_release: bool,
    /// the other commands tried while the response was held (first run of a policy only): `(label, answered)`
    others: Vec<(&'static str, bool)>,
}

/// One `Page.navigate` to the sandbox with the document's RESPONSE held by `Fetch` (`requestStage: Response`, the origin, `resourceType: Document`): wait for the pause, try
/// `Network.getCertificate` for the origin while the response is held (3 s), then `Fetch.continueResponse`, let the page load and answer the dialog it raised, if any.
/// With `others`, also try a command of each other kind while it is held: `Page.getFrameTree`, `Network.getCertificate` on a SECOND session attached to the same target.
fn held_navigation(h: &Held, others: bool, holds_dialogs: bool) -> HeldRead {
    let origin = format!("https://{HOST}:{}", h.port);
    let pattern = iris_cdp::codec::dict(vec![("urlPattern", Value::Str(format!("{origin}/*"))), ("resourceType", Value::Str("Document".into())), ("requestStage", Value::Str("Response".into()))]);
    on_page(h, "Fetch.enable", vec![("patterns", Value::List(vec![pattern]))], 10).expect("Fetch.enable");
    let from = h.b.cursor();
    let answered = std::sync::atomic::AtomicBool::new(false);
    let mut out = None;
    std::thread::scope(|sc| {
        let nav = sc.spawn(|| {
            let r = h.b.call(Some(&h.page.session), "Page.navigate", iris_cdp::codec::dict(vec![("url", Value::Str(url(h.port)))]), Deadline::after(Duration::from_secs(25)));
            answered.store(true, Ordering::SeqCst);
            r
        });
        let paused = h.b.wait_for(from, Deadline::after(Duration::from_secs(15)), "Fetch.requestPaused", |e| e.event().is_some_and(|ev| ev.method == "Fetch.requestPaused")).expect("the document's response was held");
        let ev = paused.event().unwrap();
        let id = ev.params.get("requestId").and_then(Value::as_str).expect("a request id").to_string();
        let status = match ev.params.get("responseStatusCode") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        let ty = ev.params.get("resourceType").and_then(Value::as_str).unwrap_or("").to_string();
        let dialog_before_release = h.b.pending_dialog().is_some();
        let read = on_page(h, "Network.getCertificate", vec![("origin", Value::Str(origin.clone()))], 3).map(|v| match v.get("tableNames") {
            Some(Value::List(items)) => items.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
            _ => vec![],
        });
        let mut tried = Vec::new();
        if others {
            tried.push(("Page.getFrameTree", on_page(h, "Page.getFrameTree", vec![], 3).is_ok()));
            let second = h.b.call(None, "Target.attachToTarget", iris_cdp::codec::dict(vec![("targetId", Value::Str(h.page.target_id.clone())), ("flatten", Value::Bool(true))]), Deadline::after(Duration::from_secs(5))).expect("a second session attaches");
            let sid = second.get("sessionId").and_then(Value::as_str).unwrap().to_string();
            let on_second = |m: &str, p: Vec<(&str, Value)>| h.b.call(Some(&sid), m, iris_cdp::codec::dict(p), Deadline::after(Duration::from_secs(3))).is_ok();
            tried.push(("Network.enable on a second session", on_second("Network.enable", vec![])));
            tried.push(("Network.getCertificate on a second session", on_second("Network.getCertificate", vec![("origin", Value::Str(origin.clone()))])));
        }
        let navigate_answered_before_release = answered.load(Ordering::SeqCst);
        on_page(h, "Fetch.continueResponse", vec![("requestId", Value::Str(id))], 10).expect("Fetch.continueResponse");
        let answer = nav.join().unwrap();
        assert!(answer.is_ok(), "Page.navigate after the release: {answer:?}");
        out = Some(HeldRead { read, navigate_answered_before_release, paused_status: status, paused_type: ty, dialog_before_release, others: tried });
    });
    // let the page run its script and settle: a held session's confirm is raised, answer it
    if holds_dialogs {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while h.b.pending_dialog().is_none() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        h.b.answer_dialog(true, Deadline::after(Duration::from_secs(5))).expect("the page's confirm was raised after the release and is answered");
    }
    on_page(h, "Fetch.disable", vec![], 10).expect("Fetch.disable");
    out.unwrap()
}

/// **D-14b's premise FAILS (measured 2026-12-09 on the pinned `chrome-headless-shell`, 151.0.7922.34): with the top document's RESPONSE held by `Fetch` (`requestStage: Response`),
/// `Network.getCertificate` for the origin is NEVER answered**: 12 of 12 reads timed out on a browser that HOLDS its dialogs and 12 of 12 on one that dismisses them, so the Hold policy
/// is not what stops it. The pause itself is as asked (a `Fetch.requestPaused` for the `Document`, `responseStatusCode` 200, no dialog while the body is held, and `Page.navigate` does
/// not answer until the release), but while it is held the TARGET answers no command at all: `Page.getFrameTree`, `Network.enable` and `Network.getCertificate` on a second session
/// attached to the same target time out too. So "read the certificate with the response held, then continue it" cannot be built, and the ruling says the question then returns to
/// the owner. The test asserts the TIMEOUT, so a Chrome that starts answering turns it red and reopens D-14b. Nothing of the hold is in the product code.
/// The measurement is 12 held navigations on each of the two dialog policies. Each policy's 12 are spread over three tests of four (nextest runs each test as its own process, and every one of the 24 waits out
/// a 3 s read that is never answered), the first of a policy being the one that also tries the other commands (`run == 0`). Every run of the 24 makes every assertion it made when one test made them all.
fn held_response_runs(policy: DialogPolicy, label: &str, runs: std::ops::Range<usize>) {
    let _g = serial();
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let spki = spki_of(&pinned);
    let (port, _taken, _seen) = serve_with(vec![config_of(&[&pinned], &key)], |_| 0, |_, _| CONFIRM_PAGE.to_string());
    let h = held_over(d, port, &spki, &[&spki], policy);
    on_page(&h, "Network.enable", vec![], 10).unwrap();
    let (mut timed_out, total) = (0, runs.len());
    for run in runs {
        let r = held_navigation(&h, run == 0, label == "hold");
        assert_eq!(r.paused_type, "Document", "{label} run {run}: {r:?}");
        assert_eq!(r.paused_status, Some(200), "{label} run {run}: the pause is at the RESPONSE stage: {r:?}");
        assert!(!r.dialog_before_release, "{label} run {run}: no dialog while the body is held: {r:?}");
        assert!(!r.navigate_answered_before_release, "{label} run {run}: Page.navigate answers only after the release: {r:?}");
        assert!(matches!(r.read, Err(iris_cdp::CdpError::Timeout { .. })), "{label} run {run}: Chrome answered the certificate read at the response stage: D-14b is buildable, re-measure: {r:?}");
        for (what, answered) in &r.others {
            assert!(!answered, "{label} run {run}: {what} was answered while the response was held: the target is not stalled, re-measure: {r:?}");
        }
        timed_out += 1;
    }
    eprintln!("D-14b {label}: {timed_out}/{total} reads at the response stage timed out");
}

/// The three tests of each policy hold runs 0..4, 4..8 and 8..12 between them, so the 12 are all made once.
const HELD_RUNS: [std::ops::Range<usize>; 3] = [0..4, 4..8, 8..12];

#[test]
fn a_document_response_held_with_fetch_does_not_answer_the_certificate_read_on_a_holding_browser_runs_0_to_3() {
    held_response_runs(DialogPolicy::Hold, "hold", HELD_RUNS[0].clone());
}

#[test]
fn a_document_response_held_with_fetch_does_not_answer_the_certificate_read_on_a_holding_browser_runs_4_to_7() {
    held_response_runs(DialogPolicy::Hold, "hold", HELD_RUNS[1].clone());
}

#[test]
fn a_document_response_held_with_fetch_does_not_answer_the_certificate_read_on_a_holding_browser_runs_8_to_11() {
    held_response_runs(DialogPolicy::Hold, "hold", HELD_RUNS[2].clone());
}

#[test]
fn a_document_response_held_with_fetch_does_not_answer_the_certificate_read_on_a_dismissing_browser_runs_0_to_3() {
    held_response_runs(DialogPolicy::Dismiss, "dismiss", HELD_RUNS[0].clone());
}

#[test]
fn a_document_response_held_with_fetch_does_not_answer_the_certificate_read_on_a_dismissing_browser_runs_4_to_7() {
    held_response_runs(DialogPolicy::Dismiss, "dismiss", HELD_RUNS[1].clone());
}

#[test]
fn a_document_response_held_with_fetch_does_not_answer_the_certificate_read_on_a_dismissing_browser_runs_8_to_11() {
    held_response_runs(DialogPolicy::Dismiss, "dismiss", HELD_RUNS[2].clone());
}

/// The same measurement with a navigation that is NOT a `Page.navigate` (a script sets `location.href`), so no `Page.navigate` command is pending on the session: the read and
/// `Page.getFrameTree` time out too, so the stall is the held response and not the pending command.
#[test]
fn a_document_response_held_after_a_script_started_navigation_does_not_answer_either() {
    let _g = serial();
    let h = held();
    let origin = format!("https://{HOST}:{}", h.port);
    on_page(&h, "Network.enable", vec![], 10).unwrap();
    let pattern = iris_cdp::codec::dict(vec![("urlPattern", Value::Str(format!("{origin}/*"))), ("resourceType", Value::Str("Document".into())), ("requestStage", Value::Str("Response".into()))]);
    on_page(&h, "Fetch.enable", vec![("patterns", Value::List(vec![pattern]))], 10).expect("Fetch.enable");
    let from = h.b.cursor();
    h.b.scratch_sender(&h.page.session).evaluate(&format!("location.href = '{}'", url(h.port)), Deadline::after(Duration::from_secs(5))).unwrap();
    let paused = h.b.wait_for(from, Deadline::after(Duration::from_secs(15)), "Fetch.requestPaused", |e| e.event().is_some_and(|ev| ev.method == "Fetch.requestPaused")).expect("the response was held");
    let id = paused.event().unwrap().params.get("requestId").and_then(Value::as_str).unwrap().to_string();
    let read = on_page(&h, "Network.getCertificate", vec![("origin", Value::Str(origin))], 3);
    assert!(matches!(read, Err(iris_cdp::CdpError::Timeout { .. })), "{read:?}");
    let tree = on_page(&h, "Page.getFrameTree", vec![], 3);
    assert!(matches!(tree, Err(iris_cdp::CdpError::Timeout { .. })), "{tree:?}");
    on_page(&h, "Fetch.continueResponse", vec![("requestId", Value::Str(id))], 10).unwrap();
    on_page(&h, "Fetch.disable", vec![], 10).unwrap();
}

// ---- 2026-12-10, P8-46: THE `Security` DOMAIN EVENT AS A LEAF SOURCE (the measurement asked for before anything was built) -----------------------------------------------------
//
// The question: when a page raises a `confirm` while it loads and dialogs are held, Chrome answers no command on the target, so `Network.getCertificate` (what `Check::navigate`
// sends as `Page.navigate` answers) is never answered. A candidate source that needs no command after the commit is an EVENT Chrome pushes: `Security.visibleSecurityStateChanged`
// (after `Security.enable`), whose `visibleSecurityState.certificateSecurityState.certificate` is documented as the page's certificate chain. These tests run on the pinned shell with
// the run's REAL private certificate store (`sandbox_pin::arm`, no certificate flag) and assert what Chrome does, so a Chrome roll that starts pushing the event turns them red and
// reopens the question; the counts are printed (`--nocapture`).

/// A pinned browser the way a production run has it: Chrome gets the run's private certificate store (`sandbox_pin::arm`, no certificate flag), `check` is the run's own leaf check.
struct Pinned {
    _d: Dir,
    _profile: ProfileDir,
    b: Browser,
    page: iris_cdp::Page,
    check: iris_ritual::sandbox_pin::Check,
    spki: String,
}

fn pinned_launch(d: Dir, pinned: &Path, port: u16, policy: DialogPolicy) -> Pinned {
    let spki = spki_of(pinned);
    let sbx = iris_script::sandboxes::Sandbox { name: "p5".into(), base: "app".into(), base_host: "remote-demo-dev.example-domains.test".into(), base_scheme: "https".into(), port: i64::from(port), connect: "127.0.0.1".into(), ca_file: pinned.display().to_string(), spki: spki.clone() };
    let profile = ProfileDir::create(&std::env::temp_dir()).unwrap();
    let mut opts = LaunchOptions::new(chrome(), profile.path());
    opts.dialogs = policy;
    opts.extra_args = vec![format!("--host-resolver-rules=MAP {HOST} 127.0.0.1, MAP * ~NOTFOUND")];
    let check = iris_ritual::sandbox_pin::arm(profile.path(), Some(&sbx), &mut opts).expect("the private store is built").expect("a pinned run has a check");
    assert!(opts.extra_args.iter().all(|a| !a.contains("ignore-certificate-errors")), "the pinned run passes no certificate flag");
    let b = Browser::launch(&opts).unwrap();
    let page = b.attach_page(Deadline::after(Duration::from_secs(15))).unwrap();
    Pinned { _d: d, _profile: profile, b, page, check, spki }
}

impl Pinned {
    fn on(&self, method: &str, params: Vec<(&str, Value)>, secs: u64) -> Result<Value, iris_cdp::CdpError> {
        self.b.call(Some(&self.page.session), method, iris_cdp::codec::dict(params), Deadline::after(Duration::from_secs(secs)))
    }
}

/// One event of the log: `(seq, method, session, params)`.
type Ev = (u64, String, Option<String>, Value);

/// Every event stamped at or after `from`, in the order the reader took them.
fn events_after(b: &Browser, from: iris_cdp::Cursor) -> Vec<Ev> {
    b.read_since(from).entries.into_iter().filter_map(|s| s.event().map(|e| (s.seq, e.method.clone(), e.session.clone(), e.params.clone()))).collect()
}

/// The events of the `Security` domain among `evs`.
fn security_of(evs: &[Ev]) -> Vec<&Ev> {
    evs.iter().filter(|e| e.1.starts_with("Security.")).collect()
}

fn first_seq(evs: &[Ev], method: &str) -> Option<u64> {
    evs.iter().find(|e| e.1 == method).map(|e| e.0)
}

/// Wait `ms`, then every event since `from`: the window a pushed event has to arrive in.
fn after_a_window(b: &Browser, from: iris_cdp::Cursor, ms: u64) -> Vec<Ev> {
    std::thread::sleep(Duration::from_millis(ms));
    events_after(b, from)
}

fn keys_of(v: &Value) -> Vec<String> {
    match v {
        Value::Dict(items) => items.iter().map(|(k, _)| k.clone()).collect(),
        _ => Vec::new(),
    }
}

/// The `response` of the `Network.responseReceived` of the document (`type` `Document`) in `evs`.
fn document_response(evs: &[Ev]) -> Option<&Value> {
    evs.iter().filter(|e| e.1 == "Network.responseReceived").filter(|e| e.3.get("type").and_then(Value::as_str) == Some("Document")).find_map(|e| e.3.get("response"))
}

/// MEASUREMENT 1 (P8-46, 2026-12-10, pinned `chrome-headless-shell` 151.0.7922.34): on a pinned navigation to a plain page, with `Security.enable` answered on the page's session
/// BEFORE `Page.navigate`, **Chrome pushes NO `Security.*` event for the new document: 0 of 12 runs** (and none when the domain is switched on, none when it is switched off and on
/// again after the page loaded: 0 of 3), so there is no `visibleSecurityStateChanged` and no certificate chain in it to compare with `Network.getCertificate`'s or to hand the pin's
/// judgement. The documents themselves are as a pinned run wants them (`Check::navigate` read the certificate and accepted the pin on every run: the control that the page really
/// committed under the private store, in the order `Network.responseReceived`, the `Page.navigate` answer, `Page.frameNavigated`). The headless shell has no browser-side security
/// state tracking that feeds the domain. The test asserts the ABSENCE, so a Chrome that starts pushing the event turns it red and reopens the question.
#[test]
fn security_enable_before_a_pinned_navigation_yields_no_security_event_for_the_document() {
    let _g = serial();
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let (port, _taken, _seen) = serve_with(vec![config_of(&[&pinned], &key)], |_| 0, |_, _| PAGE.to_string());
    let p = pinned_launch(d, &pinned, port, DialogPolicy::Dismiss);
    let before_enable = p.b.cursor();
    p.check.arm_network(&p.b, &p.page).unwrap();
    p.on("Security.enable", vec![], 10).expect("Security.enable is answered on the page's session");
    let at_enable = after_a_window(&p.b, before_enable, 500);
    assert!(security_of(&at_enable).is_empty(), "Security.enable pushed an event for the page it found: {:?}", security_of(&at_enable));

    let (mut committed, mut judged_pinned, mut details_first, mut security) = (0, 0, 0, 0);
    for run in 0..12 {
        let from = p.b.cursor();
        let (answer, refusal) = p.check.navigate(&p.b, &p.page, &format!("{}?run={run}", url(port)), Deadline::after(Duration::from_secs(20)));
        let nav = answer.unwrap_or_else(|e| panic!("run {run}: {e:?}"));
        assert!(nav.error_text.is_none(), "run {run}: {nav:?}");
        judged_pinned += usize::from(refusal.is_none());
        assert!(refusal.is_none(), "run {run}: the existing leaf check (getCertificate and the pin comparison) refused the true server: {refusal:?}");
        let evs = after_a_window(&p.b, from, 800);
        let loader = nav.loader_id.clone().unwrap();
        let framed = evs.iter().any(|e| e.1 == "Page.frameNavigated" && e.3.get("frame").and_then(|f| f.get("loaderId")).and_then(Value::as_str) == Some(loader.as_str()));
        committed += usize::from(framed);
        assert!(framed, "run {run}: no Page.frameNavigated for the loader the navigation answered");
        let (resp, nav_frame) = (first_seq(&evs, "Network.responseReceived"), first_seq(&evs, "Page.frameNavigated"));
        details_first += usize::from(resp < nav_frame);
        security += security_of(&evs).len();
        assert!(security_of(&evs).is_empty(), "run {run}: Chrome pushed {:?}: the Security event IS a candidate leaf source on this Chrome, re-measure", security_of(&evs).iter().map(|e| e.1.clone()).collect::<Vec<_>>());
    }
    eprintln!("P8-46 m1: documents committed {committed}/12, judged pinned by getCertificate {judged_pinned}/12, responseReceived before frameNavigated {details_first}/12, Security events {security} (none at Security.enable either)");

    // switched off and on again AFTER a document has loaded: the enable does not replay the current state either
    let mut replayed = 0;
    for _ in 0..3 {
        let from = p.b.cursor();
        p.on("Security.disable", vec![], 10).unwrap();
        p.on("Security.enable", vec![], 10).unwrap();
        let evs = after_a_window(&p.b, from, 500);
        replayed += security_of(&evs).len();
    }
    eprintln!("P8-46 m1: Security events after disable and enable on a loaded page: {replayed} (3 runs)");
    assert_eq!(replayed, 0, "Security.enable replayed the state of the loaded page");
    let _ = &p.spki;
}

/// MEASUREMENT 1, the other places to ask (P8-46): a SECOND tab attached after `Target.createTarget`, with `Security.enable` on its own session and a navigation of its own, pushes
/// no event either (0 of 3); the BROWSER-level session answers `Security.enable` too and, with it and the page's both on, pushes none (0 of 3 documents, events of any session counted); and a browser that accepts the pin by Chrome's own flag (the
/// `--ignore-certificate-errors-spki-list` stand-in the older tests use, a certificate Chrome treats as an error it was told to ignore) pushes none (0 of 3). So the silence is not
/// the private store's, the page session's, or the first tab's.
#[test]
fn security_enable_on_a_second_tab_the_browser_session_or_a_flag_accepted_certificate_yields_no_event_either() {
    let _g = serial();
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let (port, _taken, _seen) = serve_with(vec![config_of(&[&pinned], &key)], |_| 0, |_, _| PAGE.to_string());
    let p = pinned_launch(d, &pinned, port, DialogPolicy::Dismiss);

    // the browser-level session DOES answer `Security.enable` (measured: it is not `-32601` as `Network.getCertificate` is); events it pushes would carry `session: None`
    let browser_level = p.b.call(None, "Security.enable", iris_cdp::codec::dict(vec![]), Deadline::after(Duration::from_secs(5)));
    assert!(browser_level.is_ok(), "the browser session did not answer Security.enable: {browser_level:?}");
    p.check.arm_network(&p.b, &p.page).unwrap();
    p.on("Security.enable", vec![], 10).unwrap();
    let from_first = p.b.cursor();
    for run in 0..3 {
        let (answer, refusal) = p.check.navigate(&p.b, &p.page, &format!("{}?first={run}", url(port)), Deadline::after(Duration::from_secs(20)));
        answer.unwrap();
        assert!(refusal.is_none(), "{refusal:?}");
    }
    let on_first = security_of(&after_a_window(&p.b, from_first, 800)).len();
    assert_eq!(on_first, 0, "a Security event arrived with the browser-level domain and the page's both on: re-measure");

    // a second tab with its own session
    let made = p.b.call(None, "Target.createTarget", iris_cdp::codec::dict(vec![("url", Value::Str("about:blank".into()))]), Deadline::after(Duration::from_secs(10))).unwrap();
    let tab = p.b.attach_target(made.get("targetId").and_then(Value::as_str).unwrap(), Deadline::after(Duration::from_secs(10))).unwrap();
    let on_tab = |m: &str| p.b.call(Some(&tab.session), m, iris_cdp::codec::dict(vec![]), Deadline::after(Duration::from_secs(10)));
    on_tab("Network.enable").unwrap();
    let from_tab = p.b.cursor();
    on_tab("Security.enable").expect("Security.enable on the second tab");
    let mut on_second = 0;
    for run in 0..3 {
        let from = p.b.cursor();
        p.b.navigate(&tab, &format!("{}?tab={run}", url(port)), Deadline::after(Duration::from_secs(20))).unwrap();
        let evs = after_a_window(&p.b, from, 800);
        assert!(evs.iter().any(|e| e.1 == "Page.frameNavigated"), "the second tab committed the document");
        on_second += security_of(&evs).len();
    }
    let on_enable = security_of(&events_after(&p.b, from_tab)).len();
    eprintln!("P8-46 m1b: browser-level Security.enable {browser_level:?} and the page's on: Security events {on_first} over 3 documents; second tab: {on_second} over 3 documents ({on_enable} in all since its enable, any session)");
    assert_eq!(on_enable, 0, "a second tab pushed a Security event: re-measure");

    // Chrome's own flag in place of the private store: an ignored certificate error is the other way the connection is accepted
    let d2 = dir();
    let (pinned2, key2) = self_signed(&d2.0, "pinned", HOST);
    let spki2 = spki_of(&pinned2);
    let (port2, _t2, _s2) = serve_with(vec![config_of(&[&pinned2], &key2)], |_| 0, |_, _| PAGE.to_string());
    let h = held_over(d2, port2, &spki2, &[&spki2], DialogPolicy::Dismiss);
    on_page(&h, "Network.enable", vec![], 10).unwrap();
    on_page(&h, "Security.enable", vec![], 10).unwrap();
    let from = h.b.cursor();
    for run in 0..3 {
        h.b.navigate(&h.page, &format!("{}?flag={run}", url(port2)), Deadline::after(Duration::from_secs(20))).unwrap();
    }
    let evs = after_a_window(&h.b, from, 800);
    eprintln!("P8-46 m1c: flag-accepted certificate: Security events {} over 3 documents", security_of(&evs).len());
    assert!(security_of(&evs).is_empty(), "a flag-accepted certificate pushed {:?}: re-measure", security_of(&evs).iter().map(|e| e.1.clone()).collect::<Vec<_>>());
}

/// MEASUREMENT 2 (P8-46, 2026-12-10): the page's inline script raises a `confirm()` the moment it parses and the dialog Hold policy is armed. With `Security.enable` on before each
/// `Page.navigate`: **0 of 12 runs pushed a `Security.*` event**, held or not, so the event does not arrive while a confirm is held (it does not arrive when none is). What DOES
/// arrive while the confirm is held, and before it, is `Network.responseReceived` for the document (12 of 12 before `Page.javascriptDialogOpening`, the dialog 12 of 12 raised and held):
/// that event has `securityDetails` without a key (measurement 4), so it cannot carry the pin either.
#[test]
fn no_security_event_arrives_while_a_confirm_raised_at_load_is_held() {
    let _g = serial();
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let (port, _taken, _seen) = serve_with(vec![config_of(&[&pinned], &key)], |_| 0, |_, _| CONFIRM_PAGE.to_string());
    let p = pinned_launch(d, &pinned, port, DialogPolicy::Hold);
    p.check.arm_network(&p.b, &p.page).unwrap();
    p.on("Security.enable", vec![], 10).unwrap();
    let (mut held, mut details_before_dialog, mut security, mut opening_after_navigated) = (0, 0, 0, 0);
    for run in 0..12 {
        let from = p.b.cursor();
        let nav = p.on("Page.navigate", vec![("url", Value::Str(format!("{}?run={run}", url(port))))], 20).unwrap_or_else(|e| panic!("run {run}: {e:?}"));
        assert!(nav.get("errorText").is_none(), "run {run}: {nav:?}");
        wait_for_the_held_dialog(&p.b);
        held += 1;
        let evs = after_a_window(&p.b, from, 800);
        let opening = first_seq(&evs, "Page.javascriptDialogOpening").unwrap_or_else(|| panic!("run {run}: the dialog was held but no Page.javascriptDialogOpening was logged"));
        details_before_dialog += usize::from(evs.iter().any(|e| e.1 == "Network.responseReceived" && e.0 < opening && e.3.get("response").and_then(|r| r.get("securityDetails")).is_some()));
        opening_after_navigated += usize::from(first_seq(&evs, "Page.frameNavigated").is_some_and(|n| n < opening));
        security += security_of(&evs).len();
        assert!(security_of(&evs).is_empty(), "run {run}: a Security event arrived beside the held confirm: {:?}: re-measure", security_of(&evs).iter().map(|e| e.1.clone()).collect::<Vec<_>>());
        p.b.answer_dialog(true, Deadline::after(Duration::from_secs(5))).unwrap();
        p.b.wait_for(from, Deadline::after(Duration::from_secs(10)), "Page.loadEventFired", |e| e.event().is_some_and(|ev| ev.method == "Page.loadEventFired")).unwrap_or_else(|e| panic!("run {run}: the page did not finish after the answer: {e:?}"));
    }
    eprintln!("P8-46 m2: confirm held {held}/12, responseReceived (with securityDetails) before the dialog {details_before_dialog}/12, frameNavigated before the dialog {opening_after_navigated}/12, Security events {security}");
    assert_eq!(held, 12);
    assert_eq!(details_before_dialog, 12, "the document's responseReceived is pushed before the dialog opens");
}

/// MEASUREMENT 3 (P8-46, 2026-12-10): can a Security event be taken for another document's? **No `visibleSecurityStateChanged` arrives for any transition, so there is no stale chain to
/// mistake; the one `Security` event Chrome does push is `Security.certificateError`, for a connection it REFUSED, and it carries no certificate.** On one pinned session with
/// `Security.enable` on, twice over (14 navigations): sandbox page, another page of the same origin, the same host name on ANOTHER port (another origin, the pinned certificate), a
/// server whose certificate Chrome refuses (it commits `chrome-error://chromewebdata/`), back to the sandbox, `about:blank`, and a page that embeds one image from another origin
/// under the pinned certificate and one under a refused certificate (the cheap form of "a subresource from another host": a second host NAME would need a second certificate the
/// private store does not trust, which Chrome would refuse, so it cannot show a different accepted one). Result: 4 `Security` events in all, every one a `certificateError` with
/// the fields `eventId`, `errorType` and `requestURL` (one per visit of the refused origin as a document, one per load of the page whose image is refused), and 0 for the 10
/// navigations Chrome accepted. The test asserts exactly that, so a Chrome that pushes a state event, or a certificate, turns it red.
#[test]
fn no_visible_security_state_event_arrives_for_a_same_origin_cross_origin_error_or_blank_navigation_either() {
    let _g = serial();
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let (bad, bad_key) = self_signed(&d.0, "bad", "other.test");
    let truth = config_of(&[&pinned], &key);
    let (port_b, _tb, _sb) = serve_with(vec![Arc::clone(&truth)], |_| 0, |_, path| if path.ends_with(".gif") { "GIF89a".to_string() } else { PAGE.to_string() });
    let (port_c, _tc, _sc) = serve_with(vec![config_of(&[&bad], &bad_key)], |_| 0, |_, _| "GIF89a".to_string());
    let with_images = format!("<!doctype html><meta charset=utf-8><title>imgs</title><h1>Dashboard</h1><img src=https://{HOST}:{port_b}/i.gif><img src=https://{HOST}:{port_c}/i.gif>");
    let (port, _taken, _seen) = serve_with(vec![Arc::clone(&truth)], |_| 0, move |_, path| if path.starts_with("/imgs.html") { with_images.clone() } else { PAGE.to_string() });
    let p = pinned_launch(d, &pinned, port, DialogPolicy::Dismiss);
    p.check.arm_network(&p.b, &p.page).unwrap();
    p.on("Security.enable", vec![], 10).unwrap();
    let steps = [
        ("sandbox page", format!("https://{HOST}:{port}/p.html")),
        ("same origin, other page", format!("https://{HOST}:{port}/q.html")),
        ("same host name, other port (other origin, the pinned certificate)", format!("https://{HOST}:{port_b}/p.html")),
        ("a certificate Chrome refuses (error page)", format!("https://{HOST}:{port_c}/p.html")),
        ("back to the sandbox", format!("https://{HOST}:{port}/p.html?back")),
        ("about:blank", "about:blank".to_string()),
        ("a page with images from two other origins", format!("https://{HOST}:{port}/imgs.html")),
    ];
    let (mut navigations, mut security) = (0, 0);
    let mut committed: Vec<String> = Vec::new();
    let mut refusals: Vec<String> = Vec::new();
    let mut errors_by_step: Vec<(&str, usize)> = Vec::new();
    for round in 0..2 {
        for (what, to) in &steps {
            let from = p.b.cursor();
            p.on("Page.navigate", vec![("url", Value::Str(to.clone()))], 20).unwrap_or_else(|e| panic!("round {round} {what}: {e:?}"));
            let evs = after_a_window(&p.b, from, 1000);
            let framed: Vec<String> = evs.iter().filter(|e| e.1 == "Page.frameNavigated").filter_map(|e| e.3.get("frame").and_then(|f| f.get("url")).and_then(Value::as_str).map(str::to_string)).collect();
            assert!(!framed.is_empty(), "round {round} {what}: nothing committed");
            if round == 0 {
                committed.push(format!("{what} -> {}", framed.last().unwrap()));
            }
            navigations += 1;
            let sec = security_of(&evs);
            security += sec.len();
            // the ONLY `Security` event Chrome pushes is `certificateError`, for a connection it refused (the error page, and the image under the refused certificate): never for
            // a document it accepted, and `visibleSecurityStateChanged` never
            for e in &sec {
                assert_eq!(e.1, "Security.certificateError", "round {round} {what}: Chrome pushed {}: a Security event may now be a stale or a current chain, re-measure", e.1);
                assert!(what.contains("refuses") || what.contains("images"), "round {round} {what}: a certificateError for a connection that should have been accepted: {:?}", e.3);
                if round == 0 {
                    refusals.push(format!("{what}: {}", keys_of(&e.3).join(",")));
                    let carried = format!("{:?}", e.3);
                    assert!(!carried.contains(&p.spki) && !carried.contains("MII"), "the certificateError carries a certificate: {carried}");
                }
            }
            errors_by_step.push((*what, sec.len()));
        }
    }
    let seen_for = |needle: &str| errors_by_step.iter().filter(|(w, _)| w.contains(needle)).map(|(_, n)| *n).sum::<usize>();
    assert_eq!(seen_for("refuses"), 2, "one certificateError per visit of the refused origin: {errors_by_step:?}");
    assert_eq!(errors_by_step.iter().filter(|(w, _)| !w.contains("refuses") && !w.contains("images")).map(|(_, n)| *n).sum::<usize>(), 0, "{errors_by_step:?}");
    assert!(committed.iter().any(|c| c.contains("chrome-error://chromewebdata/")), "the refused certificate committed Chrome's error document: {committed:?}");
    eprintln!("P8-46 m3: {navigations} navigations, Security events {security} (all certificateError, none visibleSecurityStateChanged); per step {errors_by_step:?}; fields of a certificateError {refusals:?}; committed documents of round 1: {committed:#?}");
}

/// MEASUREMENT 4 (P8-46, 2026-12-10): what `Network.responseReceived` of the document carries about its certificate. `response.securityState` is `secure` and
/// `response.securityDetails` holds the TLS summary (protocol, key exchange group, cipher, subject name, SAN list, issuer, validity, the signed-certificate-timestamp list and
/// the certificate-transparency verdict, ...) and **no key and no DER: no field of it is, or contains, the certificate**, so the pin's SubjectPublicKeyInfo hash cannot be checked from it. The control: `Network.getCertificate` for the origin
/// answers the chain whose first certificate hashes to the pin (the comparison `Check` makes). The exact key list is printed and the absence of any certificate-bearing key
/// is asserted, so a Chrome that adds one turns this red.
#[test]
fn the_documents_response_received_carries_security_details_with_no_key_and_no_certificate() {
    let _g = serial();
    let d = dir();
    let (pinned, key) = self_signed(&d.0, "pinned", HOST);
    let (port, _taken, _seen) = serve_with(vec![config_of(&[&pinned], &key)], |_| 0, |_, _| PAGE.to_string());
    let p = pinned_launch(d, &pinned, port, DialogPolicy::Dismiss);
    p.check.arm_network(&p.b, &p.page).unwrap();
    let from = p.b.cursor();
    let (answer, refusal) = p.check.navigate(&p.b, &p.page, &url(port), Deadline::after(Duration::from_secs(20)));
    answer.unwrap();
    assert!(refusal.is_none(), "{refusal:?}");
    let evs = after_a_window(&p.b, from, 500);
    let response = document_response(&evs).expect("the document's Network.responseReceived");
    let details = response.get("securityDetails").expect("a TLS document has securityDetails");
    let keys = keys_of(details);
    eprintln!("P8-46 m4: response keys {:?}\nP8-46 m4: securityState {:?}\nP8-46 m4: securityDetails keys {keys:?}\nP8-46 m4: securityDetails {details:?}", keys_of(response), response.get("securityState"));
    assert_eq!(response.get("securityState").and_then(Value::as_str), Some("secure"), "{response:?}");
    for wanted in ["protocol", "cipher", "subjectName", "sanList", "issuer", "validFrom", "validTo"] {
        assert!(keys.iter().any(|k| k == wanted), "securityDetails has {wanted}: {keys:?}");
    }
    // nothing in it is the certificate or its key: no key of that name, and the leaf's DER (base64) is nowhere in the whole event
    let chain = p.on("Network.getCertificate", vec![("origin", Value::Str(format!("https://{HOST}:{port}")))], 10).unwrap();
    let first = match chain.get("tableNames") {
        Some(Value::List(items)) => items.first().and_then(Value::as_str).expect("a chain").to_string(),
        other => panic!("no chain: {other:?}"),
    };
    let measured = ["protocol", "keyExchange", "keyExchangeGroup", "cipher", "certificateId", "subjectName", "sanList", "issuer", "validFrom", "validTo", "signedCertificateTimestampList", "certificateTransparencyCompliance", "serverSignatureAlgorithm", "encryptedClientHello"];
    assert_eq!(keys, measured, "the field set of securityDetails changed: a new field may carry the key or the certificate, re-measure");
    assert_eq!(details.get("certificateId"), Some(&Value::Int(0)), "certificateId is the deprecated 0, not a handle on the certificate");
    let whole = format!("{:?}", evs.iter().filter(|e| e.1 == "Network.responseReceived").map(|e| &e.3).collect::<Vec<_>>());
    assert!(!whole.contains(&first), "the leaf's DER is in a Network.responseReceived");
    assert!(!whole.contains(&p.spki), "the pin's hash is in a Network.responseReceived");
    // and the control: the chain getCertificate answers is the pin's (the comparison `Check` makes)
    let leaf = iris_ritual::tls::x509::Cert::parse(&iris_ritual::visual::b64_decode(&first).unwrap()).expect("the leaf parses");
    let got = iris_ritual::visual::b64_encode(ring::digest::digest(&ring::digest::SHA256, &leaf.spki_der).as_ref());
    assert_eq!(got, p.spki, "getCertificate's first certificate hashes to the pin");
}

// ---- P8-48c stage 3 (D-14, D-21a): `prove`, `sweep` and `learn` on a pinned sandbox ----------------------------------------------------------------------------------------
//
// The three verbs used to hand a sandbox to the frozen Python, whole. They are native now and take the pin at their ONE launch, and EVERY document they load on the sandbox's origin is read as it
// commits. These tests drive the libraries the verbs are made of (`Proving`, `sweep::run`, `learn::crawl` / `measure`) against a real browser and a loopback TLS server that chooses the
// certificate by WHO ASKS, so a LATER look is the one that comes under the stand-in: each look of `prove` and of `sweep` makes its own preflight, which trusts only `ca_file` and would
// find "unreachable" in a stand-in's certificate before Chrome ever loaded anything (the shipped binary's tests, `crates/iris/tests/sandbox_pin_doors.rs`, do the same through the front).

/// Who asked, and for what: `(chrome?, index of this Chrome connection, path)`.
type AskLog = Arc<std::sync::Mutex<Vec<(bool, usize, String)>>>;

/// A TLS server on a loopback port that chooses the certificate by WHO ASKS. iris's own preflight offers ALPN `http/1.1` alone and always gets `configs[0]`; Chrome offers `h2` too, and its
/// connection number `k` (0 first) gets `configs[pick(k)]`. Each connection answers one request and closes, so every document and every resource of a page is a connection of its own.
fn serve_by_asker(configs: Vec<Arc<rustls::ServerConfig>>, pick: impl Fn(usize) -> usize + Send + Sync + 'static, body_of: impl Fn(usize, &str) -> String + Send + Sync + 'static) -> (u16, AskLog) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: AskLog = Arc::new(std::sync::Mutex::new(Vec::new()));
    let chrome_taken = Arc::new(AtomicUsize::new(0));
    let (pick, body_of) = (Arc::new(pick), Arc::new(body_of));
    let seen = Arc::clone(&log);
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(mut tcp) = tcp else { return };
            let (configs, pick, body_of, log, chrome_taken) = (configs.clone(), Arc::clone(&pick), Arc::clone(&body_of), Arc::clone(&seen), Arc::clone(&chrome_taken));
            std::thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let mut acceptor = rustls::server::Acceptor::default();
                let accepted = loop {
                    match acceptor.read_tls(&mut tcp) {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    match acceptor.accept() {
                        Ok(Some(a)) => break a,
                        Ok(None) => {}
                        Err(_) => return,
                    }
                };
                let chrome = accepted.client_hello().alpn().is_some_and(|mut a| a.any(|p| p == b"h2"));
                let k = if chrome { chrome_taken.fetch_add(1, Ordering::SeqCst) } else { usize::MAX };
                let config = Arc::clone(&configs[if chrome { pick(k) } else { 0 }]);
                let Ok(mut conn) = accepted.into_connection(config) else { return };
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut buf = [0u8; 4096];
                if let Ok(n) = tls.read(&mut buf) {
                    let path = String::from_utf8_lossy(&buf[..n]).split_whitespace().nth(1).unwrap_or("?").to_string();
                    log.lock().unwrap().push((chrome, k, path.clone()));
                    let body = body_of(k, &path);
                    let kind = if path.ends_with(".js") { "text/javascript" } else { "text/html" };
                    let head = if body == "NO-CONTENT" {
                        "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string()
                    } else if let Some(to) = body.strip_prefix("REDIRECT:") {
                        format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    } else {
                        format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    };
                    let _ = tls.write_all(head.as_bytes());
                    let _ = tls.flush();
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
            });
        }
    });
    (port, log)
}

/// What Chrome was served: `(its connection number, path)`.
fn chrome_served(log: &AskLog) -> Vec<(usize, String)> {
    log.lock().unwrap().iter().filter(|(c, _, _)| *c).map(|(_, k, p)| (*k, p.clone())).collect()
}

fn sandbox_of(port: u16, ca: &Path, spki: &str) -> iris_script::sandboxes::Sandbox {
    iris_script::sandboxes::Sandbox { name: "p5".into(), base: "app".into(), base_host: "remote-demo-dev.example-domains.test".into(), base_scheme: "https".into(), port: i64::from(port), connect: "127.0.0.1".into(), ca_file: ca.display().to_string(), spki: spki.to_string() }
}

fn world_for<'a>(me: &'a Private, browser: &std::ffi::OsString) -> World<'a> {
    World { env: &me.env, chrome_override: Some(browser.clone()), platform: iris_state::dirs::Platform::Linux, target: iris_browser::pin::Target::current(), discovery: iris_browser::discover::Mode::PythonParity, scheme_env: None }
}

fn no_judge_paths() -> iris_ritual::oneshot::Judge {
    let nowhere = PathBuf::from("/nonexistent/iris");
    iris_ritual::oneshot::Judge { contrast: false, a11y: false, ledger: nowhere.join("graduation.json"), planted: nowhere.join("planted"), root: nowhere }
}

/// The two certificates and the browser that accepts both, over a server that serves `truth` to Chrome's first `true_for` connections and the stand-in's after them.
struct Looks {
    s: Standin,
    port: u16,
    log: AskLog,
    me: Private,
}

fn looks(name: &str, true_for: usize, body_of: impl Fn(usize, &str) -> String + Send + Sync + 'static) -> Looks {
    let s = standin();
    let (port, log) = serve_by_asker(vec![Arc::clone(&s.truth), Arc::clone(&s.other)], move |k| usize::from(k >= true_for), body_of);
    let me = world(name, port, &s.pinned, &s.spki);
    Looks { s, port, log, me }
}

impl Looks {
    fn world(&self) -> World<'_> {
        world_for(&self.me, &self.s.browser)
    }

    fn sandbox(&self) -> iris_script::sandboxes::Sandbox {
        sandbox_of(self.port, &self.s.pinned, &self.s.spki)
    }

    /// One `prove` run of this site's `/p.html` as the front runs it (`prepare_prove`, `open_for_prove`, `prove::run`).
    fn prove(&self, bounce: bool) -> Value {
        let world = self.world();
        let req = iris_ritual::oneshot::Request { url: url(self.port), dpr: 1, bounce, judge: Some(no_judge_paths()), ..Default::default() };
        let prepared = iris_ritual::oneshot::prepare_prove(&req, &world, Some(self.sandbox()), None).expect("prepared");
        let mut proving = iris_ritual::oneshot::open_for_prove(&req, &world, &prepared).expect("the pinned browser opens");
        let asked = iris_ritual::prove::Asked { bounce, state: false, began: std::time::Instant::now(), budget: iris_ritual::prove::call_budget() };
        let out = iris_ritual::prove::run(&mut proving, &world, &asked);
        drop(proving);
        assert!(self.me.profile_dirs().is_empty(), "the run's profile directory (and the private HOME in it) is gone");
        out
    }
}

fn refused_by_the_pin_run(out: &Value) {
    assert_eq!(text(out, "state"), "refused:sandbox", "{out:?}");
    let reason = text(out, "reason");
    assert!(reason.contains("the pinned certificate did not sign") && reason.contains("public roots"), "{reason}");
}

/// THE FIRST DOCUMENT: the baseline of a prove run comes under a certificate the browser accepts and the pin did not sign. It is `refused:sandbox` (the whole run, not a baseline verdict), no
/// fault is run, and the log is the control: Chrome DID take the stand-in's page, so it was the check that refused it.
#[test]
fn prove_refuses_a_baseline_document_under_a_certificate_the_pin_did_not_sign() {
    let _g = serial();
    let l = looks("p848c-prove-first", 0, |_, _| PAGE.to_string());
    let out = l.prove(false);
    refused_by_the_pin_run(&out);
    assert_eq!(out.get("faults"), Some(&Value::List(Vec::new())), "{out:?}");
    assert_eq!(out.get("baseline"), Some(&Value::Null), "a refused baseline is no baseline: {out:?}");
    assert!(chrome_served(&l.log).iter().any(|(_, p)| p.starts_with("/p.html")), "the control: Chrome took the stand-in's page: {:?}", l.log.lock().unwrap());
}

/// EVERY LATER LOOK: the baseline is the true sandbox's and passes, and the FIRST FAULT's reload (the tab goes to `about:blank` and the url is loaded again) comes under the stand-in. The
/// whole run is `refused:sandbox` there; the true server's own run is the control (the same sequence, not refused).
#[test]
fn prove_refuses_a_later_look_under_another_certificate_and_not_the_true_server() {
    let _g = serial();
    let l = looks("p848c-prove-later", 1, |_, _| PAGE.to_string());
    let out = l.prove(false);
    refused_by_the_pin_run(&out);
    let served = chrome_served(&l.log);
    assert!(served.iter().any(|(k, p)| *k == 0 && p.starts_with("/p.html")) && served.iter().any(|(k, p)| *k >= 1 && p.starts_with("/p.html")), "the control: the baseline came under the true certificate and a later look under the stand-in: {served:?}");
    drop(l);
    let t = looks("p848c-prove-true", usize::MAX, |_, _| PAGE.to_string());
    let out = t.prove(false);
    assert_ne!(text(&out, "state"), "refused:sandbox", "the true pinned server is not refused: {out:?}");
    assert_eq!(out.get("baseline").and_then(|b| b.get("verdict")).and_then(Value::as_str), Some("pass"), "the baseline ran against the pinned sandbox and passed: {out:?}");
    assert!(chrome_served(&t.log).len() >= 2, "the baseline and at least one fault look both loaded the page: {:?}", t.log.lock().unwrap());
}

/// EVERY HOP OF A `--bounce`: the baseline's first mount is the true sandbox's and the first bounce hop comes under the stand-in. The run is `refused:sandbox` as a WHOLE (a verdict-shaped
/// answer a hop returns is not a result of the run).
#[test]
fn prove_refuses_a_bounce_hop_under_another_certificate() {
    let _g = serial();
    let l = looks("p848c-prove-bounce", 1, |_, _| PAGE.to_string());
    let out = l.prove(true);
    refused_by_the_pin_run(&out);
    assert_eq!(out.get("baseline"), Some(&Value::Null), "no baseline is reported for a run the pin refused: {out:?}");
    assert!(chrome_served(&l.log).len() >= 2, "the control: the first mount and a bounce load were both served: {:?}", l.log.lock().unwrap());
}

/// One sweep over two ROUTES that are two documents of the sandbox (`/p.html`, `/q.html`): `served` Chrome connections are true, the rest are the stand-in's.
fn sweep_two(l: &Looks) -> iris_ritual::sweep::Ran {
    let world = l.world();
    let req = iris_ritual::oneshot::Request { url: url(l.port), dpr: 1, settle: Some(0.0), judge: Some(no_judge_paths()), ..Default::default() };
    let prepared = iris_ritual::oneshot::prepare_sweep(&req, &world, Some(l.sandbox()), None).expect("prepared");
    let mut proving = iris_ritual::oneshot::open_for_prove(&req, &world, &prepared).expect("the pinned browser opens");
    let item = |path: &str| iris_ritual::sweep::Item { label: path.to_string(), route: path.to_string(), url: format!("https://{HOST}:{}{path}", l.port), bounce: false, ready: None, state: None };
    let plan = iris_ritual::sweep::Plan { items: vec![item("/p.html"), item("/q.html")], settle: 0.0, aliases: Vec::new(), budget: iris_ritual::prove::call_budget(), began: std::time::Instant::now() };
    let ran = iris_ritual::sweep::run(&mut proving, &world, &plan);
    drop(proving);
    assert!(l.me.profile_dirs().is_empty(), "the run's profile directory is gone");
    ran
}

/// A SECOND ROUTE: the first route's document is the true sandbox's and its row is taken; the second route's comes under the stand-in. The sweep ends THERE as a refusal: the row already taken is
/// kept, no further route is looked at and no pair is compared (never a quiet fallback to the routes that did load).
#[test]
fn sweep_refuses_a_second_route_under_another_certificate_and_keeps_the_row_it_had() {
    let _g = serial();
    let l = looks("p848c-sweep-second", 1, |_, _| PAGE.to_string());
    let ran = sweep_two(&l);
    let why = ran.refused.clone().unwrap_or_else(|| panic!("a second route under another certificate was not refused: failed={:?} rows={:?}", ran.failed, ran.rows));
    assert!(why.contains("the pinned certificate did not sign") && why.contains("public roots"), "{why}");
    assert_eq!(ran.rows.len(), 1, "the first route's row is kept and the second route has none: {:?}", ran.rows);
    assert!(ran.pairs.is_empty() && ran.failed.is_none(), "{:?}", ran.pairs);
    let served = chrome_served(&l.log);
    assert!(served.iter().any(|(_, p)| p.starts_with("/q.html")), "the control: Chrome took the second route under the stand-in: {served:?}");
    drop(l);
    let t = looks("p848c-sweep-true", usize::MAX, |_, _| PAGE.to_string());
    let ran = sweep_two(&t);
    assert!(ran.refused.is_none() && ran.failed.is_none(), "the true server is not refused: {:?} {:?}", ran.refused, ran.failed);
    assert_eq!(ran.rows.len(), 2, "both routes were looked at: {:?}", ran.rows);
}

/// THE FIRST ROUTE of a sweep is refused too, and nothing of the sweep is kept.
#[test]
fn sweep_refuses_a_first_route_under_another_certificate() {
    let _g = serial();
    let l = looks("p848c-sweep-first", 0, |_, _| PAGE.to_string());
    let ran = sweep_two(&l);
    assert!(ran.refused.is_some_and(|w| w.contains("the pinned certificate did not sign")), "{:?}", ran.failed);
    assert!(ran.rows.is_empty(), "{:?}", ran.rows);
}

/// `prove` and `sweep` refuse an allow-host the pinned certificate would vouch for BEFORE anything is dialled (`prepare_prove`, `prepare_sweep`), and the remote host's own name is no widening.
#[test]
fn prove_and_sweep_refuse_an_allow_host_under_a_pin_before_a_browser_exists() {
    let _g = serial();
    let l = looks("p848c-allow-host", usize::MAX, |_, _| PAGE.to_string());
    let world = l.world();
    for far in ["cdn.example", "*.cdn.example", "*.example-domains.test"] {
        let req = iris_ritual::oneshot::Request { url: url(l.port), dpr: 1, allow_hosts: Some(vec![far.to_string()]), ..Default::default() };
        let refused = iris_ritual::oneshot::prepare_prove(&req, &world, Some(l.sandbox()), None).err().unwrap_or_else(|| panic!("prove accepted --allow-host {far}"));
        assert_eq!(refused.state, "refused:sandbox", "{far}: {refused:?}");
        assert!(refused.reason.contains(far), "{far}: {}", refused.reason);
        let refused = iris_ritual::oneshot::prepare_sweep(&req, &world, Some(l.sandbox()), None).err().unwrap_or_else(|| panic!("sweep accepted --allow-host {far}"));
        assert_eq!(refused.state, "refused:sandbox", "{far}: {refused:?}");
    }
    // the remote host's own name widens nothing, and a run with no pin judges the same list as before
    let own = iris_ritual::oneshot::Request { url: url(l.port), dpr: 1, allow_hosts: Some(vec![HOST.to_string()]), ..Default::default() };
    assert!(iris_ritual::oneshot::prepare_prove(&own, &world, Some(l.sandbox()), None).is_ok());
    let far = iris_ritual::oneshot::Request { url: url(l.port), dpr: 1, allow_hosts: Some(vec!["cdn.example".to_string()]), ..Default::default() };
    assert!(iris_ritual::oneshot::prepare_prove(&far, &world, None, None).is_ok(), "an unpinned run keeps its allow-host");
    assert!(l.log.lock().unwrap().is_empty(), "nothing was dialled: {:?}", l.log.lock().unwrap());
    // a plan that names a sandbox the caller did not hand over is refused at the launch too, with nothing launched (`plan_run` builds the flags and refuses the list itself; the launch's own policy
    // is a second judge of the same list)
    let prepared = iris_ritual::oneshot::prepare_prove(&far, &world, None, None).expect("an unpinned prepare");
    let opened = iris_ritual::oneshot::open_for_prove(&far, &world, &prepared);
    assert!(
        matches!(&opened, Err(iris_ritual::oneshot::OpenError::Failed(w) | iris_ritual::oneshot::OpenError::Refused { reason: w, .. }) if w.contains("pinned to one certificate") && w.contains("cdn.example")),
        "the launch judged the reach again: {:?}",
        opened.err()
    );
    assert!(l.me.profile_dirs().is_empty() && l.log.lock().unwrap().is_empty(), "nothing was launched or dialled: {:?}", l.log.lock().unwrap());
}

// ---- learn ---------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// The same two certificates, for `iris learn`'s libraries: the browser a learn run launches (`open_for_learn`, the pin handed over as the front hands it), with no preflight of its own.
fn learning(l: &Looks) -> iris_ritual::oneshot::Learning {
    iris_ritual::oneshot::open_for_learn(&url(l.port), &l.world(), &PathBuf::from(&l.s.browser), Some(&l.sandbox())).expect("the pinned learn browser opens")
}

fn refused_text(r: Result<impl std::fmt::Debug, iris_ritual::learn::Refused>) -> String {
    r.expect_err("a refusal").0
}

/// A ROUTE OF THE CRAWL: the first document of the crawl comes under a certificate the pin did not sign.
#[test]
fn learn_refuses_a_crawled_document_under_another_certificate() {
    let _g = serial();
    let l = looks("p848c-learn-crawl", 0, |_, _| PAGE.to_string());
    let lr = learning(&l);
    let why = refused_text(iris_ritual::learn::crawl(lr.browser(), lr.page(), &url(l.port), 1, 5, None, 15.0, 0.2, &[], lr.check()));
    assert!(why.contains("the pinned certificate did not sign") && why.contains("public roots"), "{why}");
    drop(lr);
    assert!(chrome_served(&l.log).iter().any(|(_, p)| p.starts_with("/p.html")), "the control: Chrome took the stand-in's page: {:?}", l.log.lock().unwrap());
    assert!(l.me.profile_dirs().is_empty());
}

/// A LATER ROUTE OF THE CRAWL: the start page links to `/q.html`; the start is the true sandbox's, the linked route comes under the stand-in.
#[test]
fn learn_refuses_a_second_crawled_route_under_another_certificate_and_crawls_the_true_one() {
    let _g = serial();
    let home = "<!doctype html><meta charset=utf-8><title>h</title><h1>Home</h1><a href=\"/q.html\">Next</a><p>Real content.</p>";
    let l = looks("p848c-learn-second", 1, move |_, path| if path.starts_with("/p.html") { home.to_string() } else { PAGE.to_string() });
    let lr = learning(&l);
    let why = refused_text(iris_ritual::learn::crawl(lr.browser(), lr.page(), &url(l.port), 2, 5, None, 15.0, 0.2, &[], lr.check()));
    assert!(why.contains("the pinned certificate did not sign"), "{why}");
    drop((lr, l));
    let t = looks("p848c-learn-true", usize::MAX, move |_, path| if path.starts_with("/p.html") { home.to_string() } else { PAGE.to_string() });
    let lr = learning(&t);
    let (routes, _) = iris_ritual::learn::crawl(lr.browser(), lr.page(), &url(t.port), 2, 5, None, 15.0, 0.2, &[], lr.check()).expect("the true sandbox is crawled");
    assert!(routes.iter().any(|r| r == "/q.html"), "{routes:?}");
}

/// THE FILM: the sample's navigation is sent from inside the camera, so its commit is read THERE. The first sample's document is under the stand-in: the run is refused, the film is dropped and no
/// row exists.
#[test]
fn learn_refuses_a_filmed_document_under_another_certificate_and_builds_no_row() {
    let _g = serial();
    let l = looks("p848c-learn-film", 0, |_, _| PAGE.to_string());
    let lr = learning(&l);
    let why = refused_text(iris_ritual::learn::measure(lr.browser(), lr.page(), &url(l.port), &["/p.html".to_string()], 1, 1.0, None, 15.0, lr.check()));
    assert!(why.contains("the pinned certificate did not sign") && why.contains("public roots"), "{why}");
    assert!(chrome_served(&l.log).iter().any(|(_, p)| p.starts_with("/p.html")), "the control: Chrome took the stand-in's page: {:?}", l.log.lock().unwrap());
}

/// A SECOND SAMPLE: the first sample is the true sandbox's and filmed; the second comes under the stand-in. The whole run is refused: the first sample's row is not kept.
#[test]
fn learn_refuses_a_second_sample_under_another_certificate_and_keeps_nothing() {
    let _g = serial();
    let l = looks("p848c-learn-sample", 1, |_, _| PAGE.to_string());
    let lr = learning(&l);
    let why = refused_text(iris_ritual::learn::measure(lr.browser(), lr.page(), &url(l.port), &["/p.html".to_string()], 2, 1.0, None, 15.0, lr.check()));
    assert!(why.contains("the pinned certificate did not sign"), "{why}");
    let served = chrome_served(&l.log);
    assert!(served.iter().any(|(k, _)| *k == 0) && served.iter().any(|(k, _)| *k >= 1), "the control: the first sample was served truly and the second under the stand-in: {served:?}");
}

/// The true sandbox is filmed: a sample is taken, with the commit read at the commit and the tab still on the document when the film ends.
#[test]
fn learn_films_the_true_sandbox_under_the_pin() {
    let _g = serial();
    let l = looks("p848c-learn-true-film", usize::MAX, |_, _| PAGE.to_string());
    let lr = learning(&l);
    let rows = iris_ritual::learn::measure(lr.browser(), lr.page(), &url(l.port), &["/p.html".to_string()], 1, 1.0, None, 15.0, lr.check()).expect("the pinned sandbox is filmed");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].samples, 1, "a sample was taken: {:?}", rows[0].notes);
}

/// A DOCUMENT A SCRIPT LOADED DURING THE FILM: the page the check read is the true sandbox's; 300 ms later its own script loads another document of the same origin (a document the check
/// never read, which a film would then measure as the sandbox's page). The tab is no longer on the document that was read when the film ends, so the run is refused and the film dropped.
#[test]
fn learn_refuses_a_document_a_script_loaded_during_the_film() {
    let _g = serial();
    let hop = "<!doctype html><meta charset=utf-8><title>h</title><h1>Dashboard</h1><script>setTimeout(function(){location.href='/q.html'},300)</script>";
    let l = looks("p848c-learn-script-doc", usize::MAX, move |_, path| if path.starts_with("/p.html") { hop.to_string() } else { PAGE.to_string() });
    let lr = learning(&l);
    let why = refused_text(iris_ritual::learn::measure(lr.browser(), lr.page(), &url(l.port), &["/p.html".to_string()], 1, 2.0, None, 15.0, lr.check()));
    assert!(why.contains("a script loaded another document") && why.contains("never read"), "{why}");
    assert!(chrome_served(&l.log).iter().any(|(_, p)| p.starts_with("/q.html")), "the control: the second document really loaded: {:?}", l.log.lock().unwrap());
}

/// A COMMIT THAT IS CHROME'S OWN ERROR PAGE (a certificate the pinned store and the browser both refuse): a film has no arm to judge it, so a pinned film refuses it by name and never measures
/// the error page as the app.
#[test]
fn learn_refuses_a_commit_that_is_chromes_own_error_page() {
    let _g = serial();
    let d = dir();
    let (pinned, _key) = self_signed(&d.0, "pinned", HOST);
    let (bare, bare_key) = self_signed(&d.0, "bare", "other.test");
    let (port, log) = serve_by_asker(vec![config_of(&[&bare], &bare_key)], |_| 0, |_, _| PAGE.to_string());
    let me = world("p848c-learn-error-page", port, &pinned, &spki_of(&pinned));
    let sbx = sandbox_of(port, &pinned, &spki_of(&pinned));
    let w = world_for(&me, &chrome().into_os_string());
    let lr = iris_ritual::oneshot::open_for_learn(&url(port), &w, &chrome(), Some(&sbx)).expect("the pinned learn browser opens");
    let why = refused_text(iris_ritual::learn::measure(lr.browser(), lr.page(), &url(port), &["/p.html".to_string()], 1, 1.0, None, 15.0, lr.check()));
    assert!(why.contains("its own error page and not the sandbox's") && why.contains("ERR_CERT"), "{why}");
    assert!(chrome_served(&log).is_empty(), "Chrome refused the certificate and sent no request: {:?}", log.lock().unwrap());
}

/// A SERVER REDIRECT is one navigation (one loader), so the loader guard does not read an honest route that redirects within the sandbox as a document a script loaded: the crawl and the film both
/// take it, and both the redirecting route's and its target's connections are the true certificate's.
#[test]
fn learn_takes_a_route_that_the_server_redirects_inside_the_sandbox() {
    let _g = serial();
    let l = looks("p848c-learn-redirect", usize::MAX, |_, path| if path.starts_with("/old") { "REDIRECT:/p.html".to_string() } else { PAGE.to_string() });
    let lr = learning(&l);
    let (routes, _) = iris_ritual::learn::crawl(lr.browser(), lr.page(), &format!("https://{HOST}:{}/old", l.port), 1, 5, None, 15.0, 0.2, &[], lr.check()).expect("a redirected start is crawled");
    assert!(!routes.is_empty());
    let rows = iris_ritual::learn::measure(lr.browser(), lr.page(), &url(l.port), &["/old".to_string()], 1, 1.0, None, 15.0, lr.check()).expect("a redirected route is filmed");
    assert_eq!(rows[0].samples, 1, "{:?}", rows[0].notes);
    assert!(chrome_served(&l.log).iter().any(|(_, p)| p.starts_with("/p.html")), "the redirect was followed: {:?}", l.log.lock().unwrap());
}

/// A route that commits NOTHING (a 204) is not Chrome's error page: under the pin its sample is not taken, with the sentence a plain run gives (`navigation_of`), the tab is left on `about:blank`
/// (nothing of the sandbox is read) and the run goes on to the next route.
#[test]
fn learn_does_not_take_a_sample_of_a_route_that_commits_no_document_and_does_not_refuse_the_run() {
    let _g = serial();
    let l = looks("p848c-learn-204", usize::MAX, |_, path| if path.starts_with("/none") { "NO-CONTENT".to_string() } else { PAGE.to_string() });
    let lr = learning(&l);
    let rows = iris_ritual::learn::measure(lr.browser(), lr.page(), &url(l.port), &["/none".to_string(), "/p.html".to_string()], 1, 1.0, None, 15.0, lr.check()).expect("a 204 is not a refusal");
    assert_eq!(rows[0].samples, 0, "{:?}", rows[0].notes);
    assert!(rows[0].notes.iter().any(|n| n.contains("could not visit this route") && n.contains("204")), "{:?}", rows[0].notes);
    assert_eq!(rows[1].samples, 1, "the next route is sampled: {:?}", rows[1].notes);
}

/// THE DIALOG AT LOAD, fail-closed (D-14e), at the film's own door: a confirm the page raised is held BEFORE the certificate is read (the order `before_read` puts in place on every run, which a
/// real page reaches only by timing), Chrome does not answer the read, and the document is UNREAD: a refusal, never a measured page.
#[test]
fn learn_film_commit_read_beside_a_held_confirm_is_a_refusal_never_a_pass() {
    let _g = serial();
    let h = held();
    let sbx = iris_script::sandboxes::Sandbox { name: "p5".into(), base: "app".into(), base_host: "remote-demo-dev.example-domains.test".into(), base_scheme: "https".into(), port: i64::from(h.port), connect: "127.0.0.1".into(), ca_file: "/x/ca.pem".into(), spki: h.spki.clone() };
    let check = iris_ritual::sandbox_pin::Check::new(&sbx, &[]).unwrap();
    check.arm_network(&h.b, &h.page).unwrap();
    let mut recorded_first = false;
    let answer = check.begin_navigation_observed(&h.b, &h.page, &url(h.port), Deadline::after(Duration::from_secs(20)), &mut || {
        wait_for_the_held_dialog(&h.b);
        recorded_first = true;
    });
    assert!(recorded_first, "the seam ran before the read");
    let why = answer.expect_err("an unread certificate is a refusal");
    assert!(why.contains("would not say which certificate it used") && why.contains("a confirm dialog is open and held") && why.ends_with("so the page is not judged"), "{why}");
}
