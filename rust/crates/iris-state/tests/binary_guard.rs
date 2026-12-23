//! The test binary's "private root" guard (security audit MED-3, review MED).
//!
//! The guard passed a TMPDIR that did not exist, and the binary then judged profile directories against the box's real `/tmp` and
//! deleted a directory there. It now refuses (exit 2) unless TMPDIR exists, is a real directory and lies inside the root, and
//! unless the temp root it judges against IS that TMPDIR. These tests make no victim anywhere: they assert on the exit status.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::process::Command;

use common::Scratch;

fn run(s: &Scratch, tmpdir: &str) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_iris-state-doors"))
        .arg("sessions")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", s.path("home"))
        .env("TMPDIR", tmpdir)
        .env("XDG_CONFIG_HOME", s.path("config"))
        .env("XDG_STATE_HOME", s.path("state"))
        .env("IRIS_SESSIONS", s.path("sessions.json"))
        .env("IRIS_STATE", s.path("servers.json"))
        .output()
        .expect("the test binary");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn root() -> Scratch {
    let s = Scratch::new("guard");
    for d in ["home", "config", "state"] {
        fs::create_dir_all(s.path(d)).unwrap();
    }
    s
}

#[test]
fn it_runs_when_tmpdir_is_a_real_directory_inside_the_root() {
    let s = root();
    fs::create_dir_all(s.path("tmp")).unwrap();
    let (code, err) = run(&s, &s.text("tmp"));
    assert_eq!(code, 0, "{err}");
}

#[test]
fn it_refuses_a_tmpdir_that_does_not_exist() {
    let s = root();
    let (code, err) = run(&s, &s.text("tmp-never-made"));
    assert_eq!(code, 2, "a missing TMPDIR must stop the binary, not send it to the box's /tmp: {err}");
}

#[test]
fn it_refuses_a_tmpdir_that_is_a_file_or_a_link_out_of_the_root() {
    let s = root();
    fs::write(s.path("tmpfile"), "x").unwrap();
    assert_eq!(run(&s, &s.text("tmpfile")).0, 2, "a file is not a directory");
    let outside = Scratch::new("guard-outside");
    symlink(&outside.dir, s.path("tmplink")).unwrap();
    assert_eq!(run(&s, &s.text("tmplink")).0, 2, "a link to a directory outside the root");
    assert_eq!(run(&s, "relative/tmp").0, 2);
}
