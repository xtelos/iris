//! The `_ssl.c` line the Rust prints is the RECORDED goldens' line, not whatever the box's interpreter prints today.
//!
//! The frozen Python is going away, so the conformance goldens are the reference (the owner, 2026-12-14). Ubuntu's `python3.10` 3.10.12-1~22.04.19 now prints
//! `(_ssl.c:1009)` for a certificate-verify failure where the goldens were recorded with `(_ssl.c:1007)`; `HANDSHAKE_LINE` stays what the goldens say.
//! This test reads every golden and fails when one carries a `(_ssl.c:N)` that is not `HANDSHAKE_LINE` (every recorded message is a handshake failure:
//! a certificate verdict or a wrong version number; `READ_LINE` is the line of an alert that arrives with the response, and no golden records one), or when
//! none carries one at all (a scan that found nothing proves nothing), so the dependency on the goldens is a test and not a comment. Accepting either constant
//! for any message would pass with the two swapped, which is why each golden is held to the constant of its own message form.

use std::path::{Path, PathBuf};

fn goldens() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/goldens")
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out);
        } else if p.extension().is_some_and(|x| x == "json") {
            out.push(p);
        }
    }
}

#[test]
fn every_ssl_line_in_a_recorded_golden_is_a_line_the_rust_prints() {
    let mut all = Vec::new();
    files(&goldens(), &mut all);
    assert!(!all.is_empty(), "no goldens under {}", goldens().display());
    let (mut seen, mut wrong) = (0usize, Vec::new());
    for f in &all {
        let text = std::fs::read_to_string(f).unwrap_or_default();
        let mut rest = text.as_str();
        while let Some(i) = rest.find("(_ssl.c:") {
            let tail = &rest[i + "(_ssl.c:".len()..];
            let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
            seen += 1;
            let n: u32 = digits.parse().unwrap_or(0);
            if n != iris_ritual::tls::HANDSHAKE_LINE {
                wrong.push(format!("{}: (_ssl.c:{digits}) is not the handshake line", f.display()));
            }
            rest = tail;
        }
    }
    assert!(seen > 0, "no golden carries a `(_ssl.c:N)` line, so this test checked nothing");
    assert!(wrong.is_empty(), "the goldens hold a handshake-form line the Rust does not print (HANDSHAKE_LINE={}, READ_LINE={}):\n{}", iris_ritual::tls::HANDSHAKE_LINE, iris_ritual::tls::READ_LINE, wrong.join("\n"));
}
