//! The Rust TLS preflight against the frozen Python's, over servers this test builds and runs (P8-32, decision C-34's owed port).
//!
//! `tests/data/tls_scenarios.py` makes the certificates with the `openssl` command line tool (REQUIRED: this test FAILS, it never skips, when the tool
//! or `python3` is missing, because a differential that did not run proves nothing), serves each scenario on its own loopback port, and serves them (the frozen
//! `iris.preflight.check` answers over them are RECORDED: `tests/data/frozen/tls_differential.json`, and this test runs no Python judge). This file then runs [`iris_ritual::preflight`] over the same URLs with the same environment (`SSL_CERT_FILE`,
//! `SSL_CERT_DIR`) and compares the whole result: `ok`, `status`, `host`, `port` and the `reason` sentence, OpenSSL's words and the exception class in it
//! included. The ONE normalisation is the line number in `(_ssl.c:N)`: it is the line of the interpreter's own build, so the comparison masks it and
//! `the_ssl_line_numbers_are_the_frozen_builds` pins the constants Rust prints against the numbers the frozen Python 3.10.12 printed.
//!
//! The `python3` is `$PYTHON` or `python3`, as `bin/gate` picks it.

use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use iris_ritual::preflight::{self, SandboxPin};
use iris_verdict::Value;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().expect("the repository root")
}

fn python() -> String {
    std::env::var("PYTHON").unwrap_or_else(|_| "python3".to_string())
}

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/tls_scenarios.py")
}

/// The scenario server, killed (and waited for) whatever happens to the test.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        // closing stdin ends the scenario server, which removes its certificate directory; a server that does not end in time is killed
        drop(self.0.stdin.take());
        let end = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < end && matches!(self.0.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Text with the `_ssl.c` line number masked, the one thing that is the interpreter build's and not the behaviour's.
fn mask_lines(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("(_ssl.c:") {
        let (head, tail) = rest.split_at(i + "(_ssl.c:".len());
        out.push_str(head);
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        out.push('N');
        rest = &tail[digits..];
    }
    out.push_str(rest);
    out
}

fn masked(v: &Value) -> Value {
    match v {
        Value::Str(s) => Value::Str(mask_lines(s)),
        Value::Dict(d) => Value::Dict(d.iter().map(|(k, v)| (k.clone(), masked(v))).collect()),
        other => other.clone(),
    }
}

/// Scenarios whose answers differ on purpose, each with the reason. NOTHING else may differ. Each must still be a REFUSAL by Rust, never an accept: a
/// difference in the unsafe direction is not one this list can hold (a mutation that let the unevaluated constraint through is killed by that rule).
const KNOWN_DIFFERENCES: &[(&str, &str)] = &[
    ("name-constraints-uri-inside-permitted", "OpenSSL evaluates a URI constraint and accepts a URI inside the permitted subtree; iris does not evaluate one, so it refuses (never accepts)"),
    ("name-constraints-dirname-inside-permitted", "OpenSSL evaluates a directory-name constraint and accepts a subject inside it; iris does not evaluate one, so it refuses (never accepts)"),
    (
        "trusted-certificate-block-of-an-intermediate-trusting-serverauth",
        "OpenSSL ends the chain at a certificate whose TRUSTED CERTIFICATE block trusts serverAuth even when it is not self-signed; iris ends a chain only at a self-signed certificate, so it refuses (never accepts)",
    ),
];

/// The ports a scenario names, in the order the url and then the sandbox name them.
fn ports_of(sc: &Value) -> Vec<String> {
    let mut ports = Vec::new();
    let url = sc.get("url").and_then(Value::as_str).unwrap_or_default();
    if let Some(rest) = url.split_once("://").map(|(_, r)| r) {
        let authority = rest.split('/').next().unwrap_or_default();
        if let Some((_, port)) = authority.rsplit_once(':') {
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                ports.push(port.to_string());
            }
        }
    }
    if let Some(Value::Int(p)) = sc.get("sandbox").and_then(|s| s.get("port")) {
        ports.push(p.to_string());
    }
    ports
}

/// The frozen Python's recorded answer for `name`, with the recording run's ports and certificate directory swapped for this run's.
fn recorded_answer(recorded: &Value, sc: &Value, name: &str, this_dir: &str) -> Value {
    let result = recorded.get("results").and_then(|r| r.get(name)).unwrap_or_else(|| panic!("the frozen Python's recording has no answer for {name}"));
    let then: Vec<String> = match recorded.get("ports").and_then(|p| p.get(name)) {
        Some(Value::List(l)) => l.iter().map(|v| match v { Value::Int(i) => i.to_string(), other => panic!("{other:?}") }).collect(),
        other => panic!("no recorded ports for {name}: {other:?}"),
    };
    let now = ports_of(sc);
    assert_eq!(then.len(), now.len(), "{name}: the recording names {then:?} ports and this run {now:?}");
    let then_dir = recorded.get("dir").and_then(Value::as_str).expect("the recorded certificate directory");
    let mut text = iris_script::pyrepr::dumps_indent2(result).replace(then_dir, "\u{1}DIR\u{1}");
    for (i, p) in then.iter().enumerate() {
        text = text.replace(p.as_str(), &format!("\u{1}P{i}\u{1}"));
    }
    text = text.replace("\u{1}DIR\u{1}", this_dir);
    for (i, p) in now.iter().enumerate() {
        text = text.replace(&format!("\u{1}P{i}\u{1}"), p);
    }
    iris_state::json::loads(text.as_bytes()).unwrap_or_else(|e| panic!("{name}: the recorded answer does not parse after the swap: {e:?}"))
}

#[test]
fn every_scenario_is_answered_as_the_frozen_python_answers() {
    let root = root();
    let mut child = Command::new(python())
        .arg(script())
        .arg("serve")
        .arg(&root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("python3 must run (this test never skips)");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("piped")).read_line(&mut line).expect("the scenario server's first line");
    let _server = Server(child);
    assert!(!line.is_empty(), "the scenario server printed nothing: is `openssl` installed? (the error is above)");
    let served = iris_state::json::loads(line.as_bytes()).expect("the scenario server prints json");
    let Some(Value::List(scenarios)) = served.get("scenarios") else { panic!("no scenarios") };
    assert!(scenarios.len() > 100, "{} scenarios", scenarios.len());

    // the frozen Python's answers: RECORDED from the frozen tree at the cutover (`tests/data/frozen/tls_differential.json`), one per scenario name; each run's own ports and certificate
    // directory are swapped in (no Python judges anything here: python3 and openssl only SERVE the scenarios above). A scenario with no recorded answer fails.
    let recorded_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/tls_differential.json");
    let recorded = iris_state::json::loads(&std::fs::read(&recorded_path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", recorded_path.display()))).expect("the recording parses");
    let this_dir = {
        let healthy = scenarios.iter().find(|s| s.get("name").and_then(Value::as_str) == Some("healthy")).expect("the healthy scenario");
        let file = healthy.get("env").and_then(|e| e.get("SSL_CERT_FILE")).and_then(Value::as_str).expect("its trust file");
        Path::new(file).parent().expect("the certificate directory").to_string_lossy().into_owned()
    };

    let mut wrong = Vec::new();
    let mut passes = 0;
    for sc in scenarios {
        let name = sc.get("name").and_then(Value::as_str).expect("name").to_string();
        let url = sc.get("url").and_then(Value::as_str).expect("url").to_string();
        let timeout = match sc.get("timeout") {
            Some(Value::Float(f)) => *f,
            Some(Value::Int(i)) => *i as f64,
            other => panic!("timeout {other:?}"),
        };
        let Some(Value::Dict(env)) = sc.get("env") else { panic!("env") };
        let saved: Vec<(String, Option<std::ffi::OsString>)> = env.iter().map(|(k, _)| (k.clone(), std::env::var_os(k))).collect();
        for (k, v) in env {
            // SAFETY: the other test in this binary never touches the environment, so no other thread of this process reads or writes it while this one runs; the
            // frozen Python's own probe is a separate process with its own copy.
            unsafe {
                match v {
                    Value::Str(s) => std::env::set_var(k, s),
                    _ => std::env::remove_var(k),
                }
            }
        }
        let timeout = Duration::from_secs_f64(timeout);
        let got = match sc.get("sandbox") {
            Some(sbx @ Value::Dict(_)) => {
                let ca = sbx.get("ca_file").and_then(Value::as_str).expect("ca_file");
                let connect: IpAddr = sbx.get("connect").and_then(Value::as_str).expect("connect").parse().expect("ip");
                let sname = sbx.get("name").and_then(Value::as_str).expect("name");
                preflight::check_sandbox(&url, timeout, &SandboxPin { name: sname, connect, ca_file: Path::new(ca) })
            }
            _ => preflight::check(&url, timeout),
        };
        for (k, v) in saved {
            // SAFETY: as above.
            unsafe {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
        let want = &recorded_answer(&recorded, sc, &name, &this_dir);
        let got = match got {
            Ok(p) => p.to_value(),
            Err(e) => Value::Dict(vec![("raised".to_string(), Value::Str(format!("ValueError: {}", e.0)))]),
        };
        // the sandbox's own name differs per run only in the frozen Python's refusal text, never in Rust's input
        if let Some((_, why)) = KNOWN_DIFFERENCES.iter().find(|(n, _)| *n == name) {
            // checked BEFORE the comparison: a Rust that accepted would be "equal" to the Python that accepts, which is the very thing the entry rules out
            if matches!(got.get("ok"), Some(Value::Bool(true))) {
                wrong.push(format!("{name}: a known difference must be a refusal, and the Rust answered ok ({why})"));
            }
        } else if masked(&got) == masked(want) {
            passes += 1;
        } else {
            let reason = |v: &Value| v.get("reason").and_then(Value::as_str).map(str::to_string).or_else(|| v.get("raised").and_then(Value::as_str).map(str::to_string));
            wrong.push(format!("{name}:\n    rust   : ok={:?} status={:?} {:?}\n    python : ok={:?} status={:?} {:?}", got.get("ok"), got.get("status"), reason(&got), want.get("ok"), want.get("status"), reason(want)));
        }
    }
    assert!(wrong.is_empty(), "{} of {} scenarios differ from the frozen Python ({passes} equal):\n{}", wrong.len(), scenarios.len(), wrong.join("\n"));
}

#[test]
fn the_ssl_line_numbers_are_the_frozen_builds() {
    assert_eq!(mask_lines("a (_ssl.c:1007) b (_ssl.c:2589)"), "a (_ssl.c:N) b (_ssl.c:N)");
    assert_eq!(iris_ritual::tls::HANDSHAKE_LINE, 1007);
    assert_eq!(iris_ritual::tls::READ_LINE, 2589);
    assert_eq!(iris_ritual::tls::HANDSHAKE_TIMEOUT_LINE, 992);
}
