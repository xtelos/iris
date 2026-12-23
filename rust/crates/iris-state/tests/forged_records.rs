//! The forged-record setups of P8-09 against the Rust reaper (P8-17 acceptance 3).
//!
//! `conformance/tools/state_doors_replay.py` takes each `sec-contain-*` case (44: 41 of P8-09 and the 3 of C-10, the last of them replayed since P8-34 ported the claim: a hand-forged `sessions.json` or
//! `servers.json` beside a canary directory outside the private root and a live stranger process the harness started), runs the
//! case's own setup against the `iris-state-doors` binary of this crate in place of `bin/iris`, and compares the registry afterwards,
//! every canary file and every stranger (alive, running, answering, identity intact) with the golden the FROZEN PYTHON recorded,
//! plus each key of the answer the golden also carries. It also takes the registry-version (`reg-*`) and clock-seam (`clk-*`)
//! cases P8-13 recorded, which the SESSION-MAP gives to this row's binary. A case that did not run fails; nothing is skipped.
//!
//! The binary refuses to run outside a private root and cannot signal anything (`Refusing` logs a request on stderr, which the
//! driver fails on), so "the stranger survives" is checked twice: by the harness's own heartbeat and by the absence of a request.

mod common;

use std::path::PathBuf;
use std::process::Command;

use common::{repo_root, Scratch};

/// The test binary, built by cargo before this test runs.
fn example() -> PathBuf {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_iris-state-doors"));
    assert!(bin.is_file(), "the iris-state-doors binary is not built at {}", bin.display());
    bin
}

fn replay(extra: &[&str]) -> (bool, String) {
    let s = Scratch::new("replay");
    let out = Command::new("python3")
        .args(["-B", "-m", "conformance.tools.state_doors_replay", "--bin"])
        .arg(example())
        .args(extra)
        .current_dir(repo_root())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &s.dir)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("LC_ALL", "C.UTF-8")
        .output()
        .expect("python3 did not start (a missing python3 is a failure, never a skip)");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

#[test]
fn every_forged_record_setup_of_p8_09_is_survived_by_the_canary_and_the_stranger() {
    let (ok, text) = replay(&[]);
    assert!(ok, "the replay failed:\n{text}");
    let last = text.lines().find(|l| l.starts_with("state_doors_replay: ") && l.contains(" case(s), ")).unwrap_or_default();
    assert!(last.ends_with(" 0 different"), "{last}");
    // no variants: the two session cases whose profile directory the case never makes run exactly as written, exit code included
    assert!(!text.contains("held variant"), "{text}");
    for id in ["sec-contain-session-forged-pgid-close", "sec-contain-session-forged-pgid-down"] {
        assert!(text.lines().any(|l| l == format!("equal     {id}")), "{id} must be equal as written:\n{text}");
    }
    let contain = text.lines().filter(|l| l.starts_with("equal     sec-contain-")).count();
    assert!(contain >= 44, "all 44 containment cases ran and were equal, saw {contain}:\n{text}");
    let total: usize = last.trim_start_matches("state_doors_replay: ").split(' ').next().unwrap().parse().unwrap();
    assert!(total >= 44 + 13 + 13, "the registry-version and clock-seam rows were replayed too: {total}");
    assert!(!text.contains("DIFFERENT"), "{text}");
}

/// The replay leaves out NO containment case, and the three cases of C-10 (a stranger whose own command line does not name the recorded
/// `--user-data-dir`) are all selected: `-close`, `-down` and, since P8-34 ported the reaper's claim and the listing of a held record, `-sessions`.
#[test]
fn the_replay_leaves_out_no_containment_case_and_the_three_of_c_10_are_selected() {
    let (ok, text) = replay(&["--excluded"]);
    assert!(ok, "{text}");
    assert!(text.trim().is_empty(), "no case is excluded: {text}");
    let (ok, listed) = replay(&["--list"]);
    assert!(ok, "{listed}");
    let contain: Vec<&str> = listed.lines().filter(|l| l.starts_with("sec-contain-")).collect();
    assert_eq!(contain.len(), 44, "44 containment cases on disk, all selected: {listed}");
    for id in [
        "sec-contain-stranger-without-user-data-dir-close",
        "sec-contain-stranger-without-user-data-dir-down",
        "sec-contain-stranger-without-user-data-dir-sessions",
    ] {
        assert!(contain.contains(&id), "{id} must be selected: {listed}");
    }
}

#[test]
fn the_replay_driver_bites_a_binary_that_does_nothing() {
    // The same driver against a binary that answers `{}` and touches nothing must FAIL on the cases that need a reap or a refusal:
    // an equal result is only evidence when a wrong answer would have been called different.
    let s = Scratch::new("noop");
    let noop = s.path("noop.sh");
    std::fs::write(&noop, "#!/bin/sh\necho '{\"state\": \"closed\", \"reason\": \"noop\", \"count\": 0}'\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&noop, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new("python3")
        .args(["-B", "-m", "conformance.tools.state_doors_replay", "--bin"])
        .arg(&noop)
        .args(["--id", "sec-contain-control-own-profile-close,sec-contain-server-forged-pgid,sec-contain-session-forged-pgid-down"])
        .current_dir(repo_root())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &s.dir)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("LC_ALL", "C.UTF-8")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(!out.status.success());
    assert_eq!(text.matches("DIFFERENT").count(), 3, "{text}");
}
