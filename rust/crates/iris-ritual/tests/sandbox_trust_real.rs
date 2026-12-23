//! D-14 (2026-12-05): the private certificate store of a pinned sandbox run (`iris_ritual::sandbox_trust`), against `libnss3` and the real browser.
//!
//! * `prepare` imports the certificate of `ca_file` whose key is the pin and no other, builds the store where Chrome looks (`$HOME/.pki/nssdb`), refuses a `ca_file` it
//!   cannot read, and never reuses a directory;
//! * the `libnss3` build can run again and in parallel in one process (NSS is process-global, so the build takes turns);
//! * the user's OWN certificate store (`~/.pki/nssdb` and the XDG one) is never consulted by a pinned browser: a certificate it trusts is refused, and the same
//!   browser started the plain way, over the same files, accepts it (the control that proves the test can see the difference);
//! * a private `HOME` must not change what the page looks like: with the user's font configuration kept (`XDG_CONFIG_HOME`), a family that configuration aliases
//!   measures the same as in an unpinned browser, and a bare private `HOME` (the control) measures differently.
//!
//! **Without a browser or `openssl` these tests FAIL and never skip.**

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use iris_cdp::{codec, Browser, Deadline, DialogPolicy, LaunchOptions};
use iris_proc::profile::ProfileDir;
use iris_ritual::sandbox_trust;
use iris_script::sandboxes::Sandbox;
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
    let p = std::env::temp_dir().join(format!("iris-sbxtrust-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&p).unwrap();
    Dir(p)
}

fn openssl(args: &[&str]) -> Vec<u8> {
    let out = Command::new("openssl").args(args).output().expect("`openssl` must run: this test never skips");
    assert!(out.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn self_signed(d: &Path, file: &str, name: &str) -> (PathBuf, PathBuf) {
    let (cert, key) = (d.join(format!("{file}.pem")), d.join(format!("{file}.key")));
    openssl(&[
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650", "-subj", &format!("/CN={name}"), "-addext", &format!("subjectAltName=DNS:{name}"), "-keyout",
        key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
    ]);
    (cert, key)
}

fn spki_of(cert: &Path) -> String {
    let script = format!("openssl x509 -in {} -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64", cert.display());
    let out = Command::new("sh").arg("-c").arg(script).output().expect("openssl pipeline");
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn der_of(cert: &Path) -> Vec<u8> {
    openssl(&["x509", "-in", cert.to_str().unwrap(), "-outform", "der"])
}

fn sandbox(ca_file: &Path, spki: &str) -> Sandbox {
    Sandbox { name: "p5".into(), base: "app".into(), base_host: "remote-demo-dev.example-domains.test".into(), base_scheme: "https".into(), port: 9443, connect: "127.0.0.1".into(), ca_file: ca_file.to_string_lossy().into_owned(), spki: spki.to_string() }
}

/// A closure that answers `HOME` (and nothing else) as the environment the browser would have inherited.
fn real_env(home: &Path) -> impl Fn(&str) -> Option<String> {
    let home = home.to_string_lossy().into_owned();
    move |k| (k == "HOME").then(|| home.clone())
}

#[test]
fn prepare_trusts_the_certificate_the_pin_names_and_no_other_and_builds_the_store_where_chrome_looks() {
    let d = dir();
    let (a, _) = self_signed(&d.0, "a", "a.test");
    let (b, _) = self_signed(&d.0, "b", "b.test");
    let ca_file = d.0.join("two.pem");
    std::fs::write(&ca_file, format!("{}{}", std::fs::read_to_string(&a).unwrap(), std::fs::read_to_string(&b).unwrap())).unwrap();
    let profile = d.0.join("profile");
    std::fs::create_dir(&profile).unwrap();
    // the pin is openssl's hash of b's key: the Rust computes the same hash, or nothing would be imported
    let trust = sandbox_trust::prepare(&profile, &sandbox(&ca_file, &spki_of(&b)), &real_env(Path::new("/nonexistent-home"))).unwrap();
    assert_eq!(trust.imported, 1, "only the certificate the pin names");
    assert_eq!(trust.home, profile.join("home"));
    for f in ["cert9.db", "key4.db", "pkcs11.txt"] {
        assert!(profile.join("home/.pki/nssdb").join(f).is_file(), "{f}");
    }
    assert!(trust.env.contains(&("HOME".to_string(), profile.join("home").to_string_lossy().into_owned())));
    // a pin that matches nothing trusts nothing: the directory Chrome looks in exists (so Chrome never falls back to the user's own store) and holds no database
    let none = d.0.join("profile2");
    std::fs::create_dir(&none).unwrap();
    let empty = sandbox_trust::prepare(&none, &sandbox(&ca_file, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), &real_env(Path::new("/nonexistent-home"))).unwrap();
    assert_eq!(empty.imported, 0);
    assert!(none.join("home/.pki/nssdb").is_dir());
    assert_eq!(std::fs::read_dir(none.join("home/.pki/nssdb")).unwrap().count(), 0);
    // an unusable ca_file refuses, a directory that exists is never reused
    let gone = sandbox_trust::prepare(&d.0.join("profile3"), &sandbox(&d.0.join("missing.pem"), &spki_of(&a)), &real_env(Path::new("/x")));
    assert!(gone.unwrap_err().contains("not a usable certificate file"));
    assert!(sandbox_trust::prepare(&profile, &sandbox(&ca_file, &spki_of(&b)), &real_env(Path::new("/x"))).unwrap_err().contains("could not make"), "a second run in the same profile never reuses the first's home");
}

#[test]
fn the_legacy_font_paths_that_exist_are_linked_into_the_private_home_and_the_links_are_all_that_goes_with_it() {
    let d = dir();
    let (a, _) = self_signed(&d.0, "a", "a.test");
    let real = d.0.join("real");
    std::fs::create_dir_all(real.join(".fonts")).unwrap();
    std::fs::write(real.join(".fonts/keep.txt"), "mine").unwrap();
    // fontconfig's legacy configuration file and directory (`/etc/fonts/conf.d/50-user.conf` includes both through `$HOME`)
    std::fs::write(real.join(".fonts.conf"), "<fontconfig/>").unwrap();
    std::fs::create_dir_all(real.join(".fonts.conf.d")).unwrap();
    std::fs::write(real.join(".fonts.conf.d/10-mine.conf"), "<fontconfig/>").unwrap();
    let profile = d.0.join("profile");
    std::fs::create_dir(&profile).unwrap();
    let trust = sandbox_trust::prepare(&profile, &sandbox(&a, &spki_of(&a)), &real_env(&real)).unwrap();
    assert_eq!(std::fs::read_to_string(trust.home.join(".fonts/keep.txt")).unwrap(), "mine", "the user's legacy font directory is visible through the private HOME");
    assert_eq!(std::fs::read_to_string(trust.home.join(".fonts.conf")).unwrap(), "<fontconfig/>", "and the legacy configuration file");
    assert_eq!(std::fs::read_to_string(trust.home.join(".fonts.conf.d/10-mine.conf")).unwrap(), "<fontconfig/>", "and the legacy configuration directory");
    for name in [".fonts", ".fonts.conf", ".fonts.conf.d"] {
        assert!(std::fs::symlink_metadata(trust.home.join(name)).unwrap().file_type().is_symlink(), "{name} is a link into the user's own, never a copy");
    }
    std::fs::remove_dir_all(&profile).unwrap();
    assert_eq!(std::fs::read_to_string(real.join(".fonts/keep.txt")).unwrap(), "mine", "removing the profile directory unlinks the link and never follows it");
    assert!(real.join(".fonts.conf").is_file() && real.join(".fonts.conf.d/10-mine.conf").is_file(), "the links to the configuration go too and the user's files stay");
    // what the user does not have is not invented: no dangling link
    let bare = d.0.join("bare");
    std::fs::create_dir_all(&bare).unwrap();
    let profile2 = d.0.join("profile2");
    std::fs::create_dir(&profile2).unwrap();
    let trust = sandbox_trust::prepare(&profile2, &sandbox(&a, &spki_of(&a)), &real_env(&bare)).unwrap();
    for name in [".fonts", ".fonts.conf", ".fonts.conf.d"] {
        assert!(std::fs::symlink_metadata(trust.home.join(name)).is_err(), "{name}: nothing to link, nothing linked");
    }
}

#[test]
fn the_store_builds_again_and_in_parallel_in_one_process() {
    let d = dir();
    let (a, _) = self_signed(&d.0, "a", "a.test");
    let der = der_of(&a);
    for round in 0..2 {
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let (db, der) = (d.0.join(format!("db-{round}-{i}")), der.clone());
                std::thread::spawn(move || {
                    std::fs::create_dir_all(&db).unwrap();
                    sandbox_trust::build(&db, &[der]).map(|()| db)
                })
            })
            .collect();
        for h in handles {
            let db = h.join().unwrap().expect("a build that takes its turn");
            assert!(db.join("cert9.db").is_file(), "{}", db.display());
        }
    }
}

// ---- the browser ----------------------------------------------------------------------------------------------------------------------

/// A TLS server on a loopback port that answers every connection with `config`.
fn serve_all(config: Arc<rustls::ServerConfig>) -> u16 {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(mut tcp) = tcp else { return };
            let config = Arc::clone(&config);
            std::thread::spawn(move || {
                let Ok(mut conn) = rustls::ServerConnection::new(config) else { return };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut buf = [0u8; 4096];
                if tls.read(&mut buf).is_ok() {
                    let body = "<!doctype html><title>t</title><p>hello</p>";
                    let _ = tls.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
                    let _ = tls.flush();
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
            });
        }
    });
    port
}

fn config_of(cert: &Path, key: &Path) -> Arc<rustls::ServerConfig> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    Arc::new(rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap())
}

/// Launch the browser with `env` over its inherited environment and no certificate flag, the sandbox host mapped to the loopback.
fn launch(env: Vec<(String, String)>) -> (Browser, ProfileDir) {
    let profile = ProfileDir::create(&std::env::temp_dir()).unwrap();
    let mut opts = LaunchOptions::new(chrome(), profile.path());
    opts.dialogs = DialogPolicy::Dismiss;
    opts.extra_args = vec![format!("--host-resolver-rules=MAP {HOST} 127.0.0.1, MAP * ~NOTFOUND")];
    opts.env = env;
    (Browser::launch(&opts).unwrap(), profile)
}

fn shown_url(b: &Browser, url: &str) -> String {
    let page = b.attach_page(Deadline::after(Duration::from_secs(15))).unwrap();
    b.navigate(&page, url, Deadline::after(Duration::from_secs(20))).unwrap();
    let tree = b.call(Some(&page.session), "Page.getFrameTree", codec::dict(vec![]), Deadline::after(Duration::from_secs(10))).unwrap();
    tree.get("frameTree").and_then(|t| t.get("frame")).and_then(|f| f.get("url")).and_then(Value::as_str).unwrap_or("").to_string()
}

fn env_of(pairs: &[(&str, &Path)]) -> Vec<(String, String)> {
    pairs.iter().map(|(k, v)| ((*k).to_string(), v.to_string_lossy().into_owned())).collect()
}

/// The user's own certificate store trusts the attacker's certificate, in BOTH places Chrome could look. A browser started the plain way (the control) loads the
/// attacker's page; a pinned browser, over the very same "real" home, never consults either store and refuses it.
#[test]
fn the_users_own_certificate_store_is_never_consulted_by_a_pinned_browser() {
    let _g = serial();
    let d = dir();
    let (pinned, _) = self_signed(&d.0, "pinned", HOST);
    let (attacker, attacker_key) = self_signed(&d.0, "attacker", HOST);
    // the "real" home: both NSS locations trust the attacker's certificate
    let real = d.0.join("real");
    for db in [".pki/nssdb", ".local/share/pki/nssdb"] {
        std::fs::create_dir_all(real.join(db)).unwrap();
        sandbox_trust::build(&real.join(db), &[der_of(&attacker)]).unwrap();
    }
    let port = serve_all(config_of(&attacker, &attacker_key));
    let url = format!("https://{HOST}:{port}/");

    let (plain, _p1) = launch(env_of(&[("HOME", &real)]));
    assert_eq!(shown_url(&plain, &url), url, "the control: the plain browser trusts what the user's store trusts, so this test can see it");
    drop(plain);

    let profile = ProfileDir::create(&std::env::temp_dir()).unwrap();
    let trust = sandbox_trust::prepare(profile.path(), &sandbox(&pinned, &spki_of(&pinned)), &real_env(&real)).unwrap();
    assert_eq!(trust.imported, 1);
    let (b, _p2) = launch(trust.env);
    let shown = shown_url(&b, &url);
    assert!(shown.starts_with("chrome-error:"), "a pinned browser never opens the user's store, so the attacker's certificate is refused: {shown}");
}

/// A private HOME hides per-user fonts and font configuration unless the XDG directories keep pointing at the user's own (measured: IBM Plex disappeared under a
/// bare private HOME). The user's `fonts.conf` here rewrites a made-up family to DejaVu Sans Mono: the text measures the same in a pinned browser as in a plain one, and
/// differently in a bare private HOME (the control).
#[test]
fn a_private_home_does_not_change_how_text_is_laid_out() {
    let _g = serial();
    let d = dir();
    let (pinned, _) = self_signed(&d.0, "pinned", HOST);
    let real = d.0.join("real");
    std::fs::create_dir_all(real.join(".config/fontconfig")).unwrap();
    std::fs::write(
        real.join(".config/fontconfig/fonts.conf"),
        "<?xml version=\"1.0\"?><!DOCTYPE fontconfig SYSTEM \"fonts.dtd\"><fontconfig><match target=\"pattern\"><test name=\"family\" qual=\"any\"><string>IrisProbeFamily</string></test><edit name=\"family\" mode=\"assign\" binding=\"same\"><string>DejaVu Sans Mono</string></edit></match></fontconfig>",
    )
    .unwrap();
    let page = "data:text/html,<span id=s style=\"font:24px IrisProbeFamily\">llllllllllllWWWWWWWWWWWW</span>";
    let width = |env: Vec<(String, String)>| {
        let (b, _p) = launch(env);
        let page_target = b.attach_page(Deadline::after(Duration::from_secs(15))).unwrap();
        b.navigate(&page_target, page, Deadline::after(Duration::from_secs(20))).unwrap();
        let got = b.page_world_evaluate(&page_target.session, "String(document.getElementById('s').getBoundingClientRect().width)", Deadline::after(Duration::from_secs(10))).unwrap();
        got.as_str().unwrap_or("none").to_string()
    };
    let plain = width(env_of(&[("HOME", &real), ("XDG_CONFIG_HOME", &real.join(".config"))]));
    let bare = {
        let hollow = d.0.join("hollow");
        std::fs::create_dir_all(hollow.join(".config")).unwrap();
        width(env_of(&[("HOME", &hollow), ("XDG_CONFIG_HOME", &hollow.join(".config"))]))
    };
    let profile = ProfileDir::create(&std::env::temp_dir()).unwrap();
    let trust = sandbox_trust::prepare(profile.path(), &sandbox(&pinned, &spki_of(&pinned)), &real_env(&real)).unwrap();
    let kept = width(trust.env);
    assert_ne!(plain, "none");
    assert_ne!(bare, plain, "the control: a bare private HOME hides the user's font configuration, so this test can see it ({bare} vs {plain})");
    assert_eq!(kept, plain, "a pinned browser sees the user's font configuration through the kept XDG directories");
}
