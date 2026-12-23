//! The preflight of `graduation record --url` and the proofs (P8-32 round 2, review 5): the same sandbox rules a shoot applies.
//!
//! The Python's `_verify` reaches `preflight.check`, which consults the sandbox declarations: a URL on the shared remote host's name that no declared sandbox claims is
//! refused and never dialled. The Rust called the plain probe, which resolves the REAL remote host. Nothing here contacts any host but loopback: the refusal is a
//! reported state, and the sandbox that claims a URL is probed at its declared loopback literal on a port nothing listens on.

#![cfg(unix)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use iris_ritual::graduation::Ctx;
use iris_ritual::verify::page_preflight;

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn world(tag: &str) -> (Root, HashMap<String, String>) {
    let root = std::env::temp_dir().join(format!("iris-gp-{tag}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(root.join("config/iris")).unwrap();
    std::fs::create_dir_all(root.join("home")).unwrap();
    // iris ships no profile, so the "remote host" these tests refuse and claim is the host of ONE guarded remote profile file (owner-only directory and file)
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new().mode(0o700).create(root.join("config/iris/profiles")).unwrap();
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join("config/iris/profiles/remote-demo.json")).unwrap();
        std::io::Write::write_all(
            &mut f,
            br#"{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/app/"], "scheme": "https", "host": "remote-demo.example.test", "remote": true}"#,
        )
        .unwrap();
    }
    let mut env = HashMap::new();
    env.insert("HOME".to_string(), root.join("home").to_string_lossy().into_owned());
    env.insert("XDG_CONFIG_HOME".to_string(), root.join("config").to_string_lossy().into_owned());
    (Root(root), env)
}

fn ctx(env: &HashMap<String, String>) -> Ctx<'_> {
    Ctx::new(env, PathBuf::from("/nonexistent/graduation.json"), PathBuf::from("/nonexistent/planted"), PathBuf::from("/nonexistent"))
}

fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    l.local_addr().unwrap().port()
}

#[test]
fn a_dev_host_url_no_sandbox_claims_is_refused_and_never_dialled() {
    let (_root, env) = world("refused");
    let started = std::time::Instant::now();
    let (pf, claimed) = page_preflight(&ctx(&env), "https://remote-demo.example.test:9443/").expect("a URL the parser reads");
    let reason = pf.reason.clone().unwrap_or_default();
    assert!(!pf.ok && !claimed, "{reason}");
    assert!(reason.contains("sandbox refused") && reason.contains("no sandboxes are declared"), "the refusal, not a failed lookup of the real host: {reason}");
    assert!(!reason.contains("did not resolve") && !reason.contains("resolve"), "nothing tried to resolve the real remote host: {reason}");
    assert!(started.elapsed() < Duration::from_secs(5), "a refusal does not wait on a network: {:?}", started.elapsed());
}

#[test]
fn a_url_a_declared_sandbox_claims_is_probed_at_its_loopback_literal_and_is_flagged_so_the_proof_browser_never_loads_it() {
    let (root, env) = world("claimed");
    let port = closed_port();
    // an existing certificate file and a well-formed key hash are all `sandboxes.json` checks of an entry; the probe then dials 127.0.0.1:<port>, which is closed
    let ca = root.0.join("ca.pem");
    std::fs::write(&ca, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").unwrap();
    let spki = format!("{}=", "A".repeat(43));
    let file = root.0.join("config/iris/sandboxes.json");
    std::fs::write(&file, format!("{{\"p1\": {{\"base\": \"remote-demo\", \"port\": {port}, \"connect\": \"127.0.0.1\", \"ca_file\": {:?}, \"spki\": \"{spki}\"}}}}", ca.to_string_lossy())).unwrap();
    let (pf, claimed) = page_preflight(&ctx(&env), &format!("https://remote-demo.example.test:{port}/")).expect("parsed");
    assert!(claimed, "a declared sandbox claims this origin: {:?}", pf.reason);
    assert!(!pf.ok, "nothing listens on the loopback forward: {:?}", pf.reason);
}

#[test]
fn a_url_that_is_not_on_the_dev_host_takes_the_plain_probe() {
    let (_root, env) = world("plain");
    let port = closed_port();
    let (pf, claimed) = page_preflight(&ctx(&env), &format!("http://127.0.0.1:{port}/")).expect("parsed");
    assert!(!claimed && !pf.ok);
    assert!(!pf.reason.clone().unwrap_or_default().contains("sandbox"), "{:?}", pf.reason);
}
