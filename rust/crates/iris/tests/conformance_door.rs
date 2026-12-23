//! The CONFORMANCE build, built for real and run: the one build that honours the row-scoped routing table.
//!
//! `cargo build -p iris --features conformance` is run here into a target directory of its own (the outer build holds the
//! workspace's; `support::conformance_binary`), and the binary is placed in the same sentinel tree `front_binary.rs` uses. The same argv is then run through
//! the shipped build (`CARGO_BIN_EXE_iris`) and the conformance build, so each assertion about the door has its control. Since P8-48c stage 2 the
//! shipped table has NO Python route, so the table a test hands the conformance build names the Python by an explicit `python` entry, and the shipped build
//! shows it ignores the variable by answering the same argv itself.
#![cfg(unix)]

mod support;

use std::path::PathBuf;
use support::{base_env, conformance_binary, os, run, sentinel_ran, shipped_binary, stamps, tree, with, Tree};

fn shipped() -> PathBuf {
    shipped_binary()
}

fn trees(name: &str) -> (Tree, Tree) {
    (tree(&format!("{name}-shipped"), &shipped()), tree(&format!("{name}-conf"), conformance_binary()))
}

fn env_for(t: &Tree, table: &str) -> Vec<(&'static str, std::ffi::OsString)> {
    with(with(base_env(t), "IRIS_IMPL_LOG", &t.log), "IRIS_ROUTE_TABLE", table)
}

#[test]
fn the_conformance_build_reads_the_table_and_the_shipped_build_does_not() {
    let (shipped_tree, conf) = trees("usage");
    // P8-48c stage 2 made the root's usage error the front's own in the shipped table, so what tells the two builds apart is a table that names the Python: `bogus` under `*=python` is
    // the stand-in's answer in the conformance build (it read the table) and the front's own usage error in the shipped build (it did not)
    let args = os(&["bogus"]);
    let a = run(&shipped_tree.front, &shipped_tree.cwd, &args, &env_for(&shipped_tree, "*=python"), b"");
    assert_eq!(a.code, Some(2), "the shipped build ignores the table: the front answered");
    assert_eq!(stamps(&shipped_tree).as_deref(), Some("rust\n"));
    assert!(!sentinel_ran(&shipped_tree), "Python must not have been asked");

    let py = run(&conf.front, &conf.cwd, &args, &env_for(&conf, "*=python"), b"");
    assert_eq!(py.code, Some(0), "the conformance build read `*=python`: the stand-in answered");
    assert_eq!(stamps(&conf).as_deref(), Some("python\n"));
    assert!(sentinel_ran(&conf));

    // and the same build under `*=usage` answers the usage error itself (the usage-only entry of the row-scoped tables)
    let _ = std::fs::remove_file(&conf.log);
    let _ = std::fs::remove_file(&conf.ran);
    let b = run(&conf.front, &conf.cwd, &args, &env_for(&conf, "*=usage"), b"");
    assert_eq!(b.code, Some(2));
    assert!(b.stdout.is_empty());
    assert!(b.err().starts_with("usage: iris [-h]"), "{}", b.err());
    assert!(b.err().contains("iris: error: argument cmd: invalid choice: 'bogus'"), "{}", b.err());
    assert_eq!(stamps(&conf).as_deref(), Some("rust\n"));
    assert!(!sentinel_ran(&conf), "Python must not have been asked");
}

#[test]
fn a_conformance_build_with_no_table_is_the_shipped_table() {
    let (_, conf) = trees("notable");
    let env = with(base_env(&conf), "IRIS_IMPL_LOG", &conf.log);
    // since P8-48c stage 2 the shipped table has no Python route, so a build with no table answers `-h`, the root and an unknown verb itself: an EMPTY table (every entry the Python's) would hand them over
    for (argv, code) in [(os(&["media", "remux", "take.mp4", "o.mp4", "--help"]), 0), (os(&["-h"]), 0), (os(&["bogus"]), 2), (os(&[]), 2), (os(&["ports", "nan"]), 2)] {
        let _ = std::fs::remove_file(&conf.log);
        let r = run(&conf.front, &conf.cwd, &argv, &env, b"");
        assert_eq!(r.code, Some(code), "{argv:?}");
        assert_eq!(stamps(&conf).as_deref(), Some("rust\n"), "{argv:?}");
    }
    assert!(!sentinel_ran(&conf), "the Python was never asked");
}

#[test]
fn no_verb_and_an_unknown_verb_exit_2_natively() {
    let (_, conf) = trees("exit2");
    for (args, on_stdout) in [(os(&[]), true), (os(&["bogus"]), false), (os(&["session", "nope"]), false), (os(&["tab", "--bogus"]), false)] {
        let _ = std::fs::remove_file(&conf.log);
        let r = run(&conf.front, &conf.cwd, &args, &env_for(&conf, "*=usage"), b"");
        assert_eq!(r.code, Some(2), "{args:?}");
        assert_eq!(!r.stdout.is_empty(), on_stdout, "{args:?}: no verb prints its usage on stdout, an error on stderr");
        assert_eq!(stamps(&conf).as_deref(), Some("rust\n"), "{args:?}");
        assert!(!sentinel_ran(&conf), "{args:?}");
    }
}

#[test]
fn a_group_with_no_sub_verb_is_answered_by_the_front_which_reaps_first_since_p8_34() {
    // `cli.main` reaps expired sessions before a group verb prints its usage. Until P8-34 the front could not reap, so the Python answered (`Why::WorkBeforeUsage`);
    // the reaper is native now, so the front reaps (`session_group_reaps.rs`) and answers the usage itself: exit 2, stamped `rust`, the Python never run
    let (_, conf) = trees("group");
    for group in ["session", "media", "tab"] {
        let _ = std::fs::remove_file(&conf.log);
        let _ = std::fs::remove_file(&conf.ran);
        // the front reaps on the way in: it does so over a private registry, never the box's own
        let env = with(with(with(env_for(&conf, "*=usage"), "HOME", &conf.root), "IRIS_SESSIONS", conf.root.join("sessions.json")), "IRIS_STATE", conf.root.join("servers.json"));
        let r = run(&conf.front, &conf.cwd, &os(&[group]), &env, b"");
        assert_eq!(r.code, Some(2), "{group}: the front's usage, not the Python's");
        assert_eq!(stamps(&conf).as_deref(), Some("rust\n"), "{group}");
        assert!(!sentinel_ran(&conf), "{group}: the Python was not run");
    }
}

#[test]
fn a_native_entry_forced_to_fail_is_not_retried_in_python() {
    let (_, conf) = trees("forced");
    let r = run(&conf.front, &conf.cwd, &os(&["shoot", "http://localhost:1/", "--json"]), &env_for(&conf, "shoot=fail"), b"");
    assert_eq!(r.code, Some(70), "the native failure is the answer");
    assert!(r.err().contains("forced to fail"), "{}", r.err());
    assert_eq!(stamps(&conf).as_deref(), Some("rust\n"), "one line, and it says rust");
    assert!(!sentinel_ran(&conf), "the Python must never be asked after a native failure");
}

#[test]
fn one_flag_outside_the_native_set_goes_whole_to_python_and_is_stamped_so() {
    let (_, conf) = trees("outside");
    let args = os(&["shoot", "http://localhost:1/", "--json", "--dpr", "0"]);
    let r = run(&conf.front, &conf.cwd, &args, &env_for(&conf, "shoot=usage:--json"), b"");
    assert_eq!(r.code, Some(0), "the Python answered the whole invocation");
    assert_eq!(stamps(&conf).as_deref(), Some("python\n"));
    assert!(sentinel_ran(&conf));
    for a in ["arg=[shoot]", "arg=[http://localhost:1/]", "arg=[--json]", "arg=[--dpr]", "arg=[0]"] {
        assert!(r.out().contains(a), "the Python must have been handed every argument unchanged, missing {a}: {}", r.out());
    }
    // the control: the same argv with the flag inside the set is a native usage error
    let _ = std::fs::remove_file(&conf.log);
    let _ = std::fs::remove_file(&conf.ran);
    let r = run(&conf.front, &conf.cwd, &args, &env_for(&conf, "shoot=usage:--json+--dpr"), b"");
    assert_eq!(r.code, Some(2));
    assert_eq!(stamps(&conf).as_deref(), Some("rust\n"));
    assert!(!sentinel_ran(&conf));
}

#[test]
fn a_misspelt_verb_in_the_table_leaves_the_verb_where_it_was_and_the_stamp_says_so() {
    let (_, conf) = trees("misspelt");
    // every entry of the shipped table is native since P8-48c stage 2, so the misspelling that matters is of a `python` entry: `(roott)` names nothing, so `bogus` stays the front's (`rust`), and the
    // stamp is where the table that did nothing shows
    let args = os(&["bogus"]);
    let r = run(&conf.front, &conf.cwd, &args, &env_for(&conf, "(roott)=python"), b"");
    assert_eq!(r.code, Some(2), "the entry named nothing: the front's own usage error");
    assert_eq!(stamps(&conf).as_deref(), Some("rust\n"), "the stamp is where a misspelling shows");
    assert!(!sentinel_ran(&conf));
    // the control: spelt right, the same argv is the stand-in's
    let _ = std::fs::remove_file(&conf.log);
    let r = run(&conf.front, &conf.cwd, &args, &env_for(&conf, "(root)=python"), b"");
    assert_eq!(r.code, Some(0));
    assert_eq!(stamps(&conf).as_deref(), Some("python\n"));
    assert!(sentinel_ran(&conf));
}

#[test]
fn a_conformance_build_takes_its_python_from_the_override_variable() {
    let (_, conf) = trees("override");
    let other = conf.root.join("other-iris");
    std::fs::write(&other, "#!/bin/sh\necho OTHER\nexit 9\n").unwrap();
    support::executable(&other);
    // (the hand-over is named by the table: the shipped table has none)
    let env = with(with(base_env(&conf), "IRIS_ROUTE_TABLE", "media/remux=python"), "IRIS_FRONT_PYTHON", &other);
    let r = run(&conf.front, &conf.cwd, &os(&["media", "remux", "take.mp4", "o.mp4", "--help"]), &env, b"");
    assert_eq!(r.code, Some(9));
    assert_eq!(r.out(), "OTHER\n");
    // a missing override is named, never a search
    let env = with(with(base_env(&conf), "IRIS_ROUTE_TABLE", "media/remux=python"), "IRIS_FRONT_PYTHON", conf.root.join("nope"));
    let r = run(&conf.front, &conf.cwd, &os(&["media", "remux", "take.mp4", "o.mp4", "--help"]), &env, b"");
    assert_eq!(r.code, Some(127));
    assert!(r.err().contains("is not an executable file"), "{}", r.err());
}

#[test]
fn the_resolve_door_says_who_would_answer_and_runs_nothing_and_the_shipped_build_ignores_it() {
    // the harness asks a conformance build this of every case it is about to run under a `--route-table` (`execute.hands_over_refusal`): the word, never the run
    let (shipped_tree, conf) = trees("resolve");
    let args = os(&["shoot", "http://localhost:1/", "--json", "--dpr", "2"]);
    for (table, word) in [
        ("*=python", "python: TableSaysPython"),
        ("*=usage", "python: NothingNativeToRun"),
        ("shoot=usage:--json", "python: FlagOutsideNativeSet(\"--dpr\")"),
        ("shoot=shoot:--json+--dpr", "native"),
    ] {
        let _ = std::fs::remove_file(&conf.log);
        let _ = std::fs::remove_file(&conf.ran);
        let r = run(&conf.front, &conf.cwd, &args, &with(env_for(&conf, table), "IRIS_CONFORMANCE_RESOLVE", "1"), b"");
        assert_eq!(r.code, Some(0), "{table}");
        assert_eq!(r.out(), format!("{word}\n"), "{table}");
        assert!(!conf.log.exists(), "{table}: nothing answered, so nothing is stamped");
        assert!(!sentinel_ran(&conf), "{table}: the Python was not asked");
    }
    // an empty value is no question, and the shipped build never reads the variable: it ran the verb (the usage error of an unknown verb, on stderr), so a release build cannot pass for the door
    let bogus = os(&["bogus"]);
    let r = run(&conf.front, &conf.cwd, &bogus, &with(env_for(&conf, "*=usage"), "IRIS_CONFORMANCE_RESOLVE", ""), b"");
    assert_eq!(r.code, Some(2));
    let r = run(&shipped_tree.front, &shipped_tree.cwd, &bogus, &with(env_for(&shipped_tree, "*=python"), "IRIS_CONFORMANCE_RESOLVE", "1"), b"");
    assert_eq!(r.code, Some(2), "the shipped build answered the argv itself");
    assert!(r.stdout.is_empty(), "{}", r.out());
    assert!(r.err().contains("invalid choice: 'bogus'"), "{}", r.err());
}

#[test]
fn a_native_answer_with_the_stamp_variable_unset_writes_no_file() {
    let (_, conf) = trees("native-unset");
    let env = with(base_env(&conf), "IRIS_ROUTE_TABLE", "*=usage");
    let r = run(&conf.front, &conf.cwd, &os(&["bogus"]), &env, b"");
    assert_eq!(r.code, Some(2));
    assert!(!conf.log.exists());
}
