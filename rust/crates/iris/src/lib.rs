//! `iris`, the front binary of the Rust port (P8-20): it parses every verb and flag of the frozen CLI, consults ONE
//! compiled-in table keyed by verb and native flag set (SPEC C-6), answers what the table says is native, hands everything
//! else to the frozen Python unchanged, and stamps who answered into `IRIS_IMPL_LOG` (C-17).
//!
//! The order of an invocation is fixed and nothing in it is a retry:
//!
//! 1. read argv with [`argparse`] (a port of the Python 3.10 parser, generated grammar in [`grammar`]);
//! 2. [`route::decide`]: from argv and the table alone, Python or native. This is the ONLY place a second implementation
//!    is chosen (invariant I-2), and it is chosen before anything runs ([`route::resolve_in`] is its pure half, and yields the Python only
//!    from a table entry: no handler returns a decision, every `*_cli::decide` returns an answer, P8-48c stage 4);
//! 3. native: write the answer, stamp `rust`, exit with its code. A native answer that is a failure is exactly that
//!    answer: Python is never asked afterwards;
//! 4. Python: stamp `python`, then [`handoff`] execs the frozen `bin/iris` with the same argv, stdin and environment.
//!
//! P8-20 shipped every verb on Python, so the front was a transparent router; each porting row flipped its line, and since P8-48c the SHIPPED
//! table has no Python entry at all (`tests/no_python.rs` walks it), so step 4 is reached only by a conformance build's row-scoped table
//! ([`conformance`], `IRIS_ROUTE_TABLE`, the oracle until P8-56) and by `iris mcp` on a platform with no server loop (P8-51).

pub mod argparse;
pub mod baseline_cli;
pub mod browser_cli;
#[cfg(any(test, feature = "conformance"))]
pub mod conformance;
pub mod cut_cli;
pub mod doctor;
pub mod flow_cli;
pub mod grammar;
pub mod learn_cli;
pub mod record_cli;
pub mod look_cli;
#[cfg(unix)]
pub mod mcp;
pub mod handoff;
pub mod measure_cli;
pub mod media_cli;
pub mod model;
pub mod act_cli;
pub mod held_cli;
pub mod observe_cli;
pub mod route;
pub mod profile_run;
pub mod profile_file;
pub mod prove_cli;
pub mod sweep_cli;
pub mod sandbox_run;
pub mod serve;
pub mod session_cli;
pub mod shoot;
pub mod snap_cli;
pub mod verify_cli;
pub mod side_cli;
pub mod stamp;
pub mod types;
pub mod verbs;

use std::ffi::{OsStr, OsString};
use std::io::Write;

use handoff::{Launch, PythonLauncher};
use iris_verdict::userinfo;
use route::{Answer, Decision, Table};
use stamp::Who;

/// The environment variable of the row-scoped table. Only a conformance build reads it.
pub const ROUTE_TABLE_VAR: &str = "IRIS_ROUTE_TABLE";
/// The environment variable that points a conformance build at a Python `bin/iris`. Only a conformance build reads it.
pub const FRONT_PYTHON_VAR: &str = "IRIS_FRONT_PYTHON";
/// The stamp file (SPEC C-17).
pub const IMPL_LOG_VAR: &str = "IRIS_IMPL_LOG";

/// The variable that makes a conformance build SAY who would answer an argv instead of answering it. Only a conformance build reads it; a release build ignores it.
pub const RESOLVE_VAR: &str = "IRIS_CONFORMANCE_RESOLVE";

/// True in a build that has the row-scoped door. A release build is built without it.
pub const CONFORMANCE_BUILD: bool = cfg!(feature = "conformance");

/// The table this build routes by: the shipped one, and in a conformance build the shipped one with `route_var` applied.
/// A release build ignores `route_var` whatever it holds.
#[must_use]
pub fn table_for_build(route_var: Option<&OsStr>) -> Table {
    #[cfg(feature = "conformance")]
    {
        if let Some(spec) = route_var {
            return conformance::table_from_spec(&spec.to_string_lossy());
        }
    }
    let _ = route_var;
    Table::shipped()
}

/// Who would answer `args` under `table`, said and not run (the conformance build's resolve door, [`RESOLVE_VAR`]): `native`, or `python: <why>` ([`route::Why`]). It follows the order of
/// [`run`] and of `main`: the front-level verbs that are answered before the table is consulted (`browser`, and the three side entry points `timeline`, `checks`, `graduation`: no table
/// entry names them and none reaches the Python), then an `iris mcp` the table serves, then [`route::resolve`], the pure half of the router (`Resolution::Python` is the only way an
/// argv reaches the Python). Nothing is opened, started, reaped or dialled to produce the word, so the conformance harness can ask it of every case it is about to run.
#[must_use]
pub fn explain(args: &[OsString], table: &Table) -> String {
    if matches!(args.first().and_then(|a| a.to_str()), Some("browser" | "timeline" | "checks" | "graduation")) {
        return "native".to_string();
    }
    #[cfg(unix)]
    if mcp::serves(args, table) {
        return "native".to_string();
    }
    match route::resolve(args, table) {
        route::Resolution::Python(why) => format!("python: {why:?}"),
        _ => "native".to_string(),
    }
}

/// A verb masks a url's password in the document it renders (`iris_verdict::userinfo::seal_value`); what goes to stderr is iris's own sentences, masked here.
fn emit(out: &mut dyn Write, err: &mut dyn Write, answer: &Answer, args: &[OsString]) {
    // a url this call was handed, quoted back in a sentence or in a usage error
    let quoted = userinfo::Quoted::new(args.iter().filter_map(|a| a.to_str()));
    let _ = out.write_all(quoted.apply(&answer.stdout).as_bytes());
    let _ = out.flush();
    let _ = err.write_all(userinfo::mask_text(&quoted.apply(&answer.stderr)).as_bytes());
    let _ = err.flush();
}



/// Answer one invocation. Returns the exit code. For a Python-routed invocation on Unix the launcher replaces the
/// process and this does not return; a launcher that returns (a test's, or a platform without `exec`) gives the code.
pub fn run(
    args: &[OsString],
    table: &Table,
    impl_log: Option<&OsStr>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    python: &mut dyn PythonLauncher,
) -> i32 {
    // `iris browser ...` is an addition the frozen Python does not have (SPEC C-13), so it is answered before the table is consulted:
    // the generated grammar (and so the root's list of verbs) stays the Python's, and this is the one front-level verb.
    if let Some(answer) = browser_cli::intercept(args) {
        emit(out, err, &answer, args);
        stamp::record(impl_log, Who::Rust);
        return answer.code;
    }
    // `iris checks` and `iris graduation` are the same kind of addition (SPEC C-26, C-13): the frozen Python reaches them as `python3 -m iris.checks`
    // and `python3 -m iris.graduation`, so no routing-table entry names them and the generated grammar stays the Python's own.
    if let Some(answer) = side_cli::intercept(args, table.browser_discovery()) {
        emit(out, err, &answer, args);
        stamp::record(impl_log, Who::Rust);
        return answer.code;
    }
    match route::decide(args, table) {
        Decision::Native(answer) => {
            emit(out, err, &answer, args);
            stamp::record(impl_log, Who::Rust);
            answer.code
        }
        Decision::Python(_) => {
            if let Err(message) = python.prepare() {
                let _ = writeln!(err, "{message}");
                return 127;
            }
            stamp::record(impl_log, Who::Python);
            match python.launch(args) {
                Launch::Exited(code) => code,
                Launch::Failed(message) => {
                    let _ = writeln!(err, "{message}");
                    126
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use route::{Handler, Route};

    #[derive(Default)]
    struct Fake {
        prepared: usize,
        launched: Vec<Vec<OsString>>,
        fail_prepare: bool,
    }

    impl PythonLauncher for Fake {
        fn prepare(&mut self) -> Result<(), String> {
            self.prepared += 1;
            if self.fail_prepare { Err("iris: no python".to_string()) } else { Ok(()) }
        }
        fn launch(&mut self, args: &[OsString]) -> Launch {
            self.launched.push(args.to_vec());
            Launch::Exited(42)
        }
    }

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    /// The shipped table with the root entry named `python` (what a conformance build's `(root)=python` makes): the shipped table itself has no Python route since P8-48c stage 2, so a
    /// test of the hand-over names the entry it hands over by.
    fn root_on_python() -> Table {
        let mut table = Table::shipped();
        assert!(table.set("", Route::Python));
        table
    }

    fn scratch_log(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-run-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("impl.log")
    }

    #[test]
    fn a_python_routed_invocation_is_handed_over_whole_and_stamped_python() {
        let log = scratch_log("python");
        let (mut out, mut err, mut py) = (Vec::new(), Vec::new(), Fake::default());
        let args = os(&["bogus"]);
        let code = run(&args, &root_on_python(), Some(log.as_os_str()), &mut out, &mut err, &mut py);
        assert_eq!(code, 42);
        assert_eq!(py.launched, vec![args]);
        assert!(out.is_empty() && err.is_empty());
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "python\n");
        std::fs::remove_dir_all(log.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_native_answer_is_stamped_rust_and_never_hands_over() {
        let log = scratch_log("native");
        let mut table = Table::shipped();
        table.set("ports", Route::Native { flags: None, handler: Handler::Usage });
        let (mut out, mut err, mut py) = (Vec::new(), Vec::new(), Fake::default());
        let code = run(&os(&["ports", "nan"]), &table, Some(log.as_os_str()), &mut out, &mut err, &mut py);
        assert_eq!(code, 2);
        assert!(py.launched.is_empty() && py.prepared == 0);
        assert!(String::from_utf8(err).unwrap().contains("iris ports: error: argument port: invalid int value: 'nan'"));
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "rust\n");
        std::fs::remove_dir_all(log.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_native_entry_forced_to_fail_is_not_retried_in_python() {
        let log = scratch_log("forced");
        let mut table = Table::shipped();
        table.set("shoot", Route::Native { flags: None, handler: Handler::ForcedFailure });
        let (mut out, mut err, mut py) = (Vec::new(), Vec::new(), Fake::default());
        let code = run(&os(&["shoot", "http://x/"]), &table, Some(log.as_os_str()), &mut out, &mut err, &mut py);
        assert_eq!(code, 70, "the native failure is the answer");
        assert!(py.launched.is_empty(), "Python must never be asked after a native failure");
        assert_eq!(py.prepared, 0, "Python must not even be looked for");
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "rust\n", "one line, and it says rust");
        std::fs::remove_dir_all(log.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_flag_outside_the_native_set_goes_whole_to_python_and_is_stamped_python() {
        let log = scratch_log("outside");
        let mut table = Table::shipped();
        table.set("shoot", Route::Native { flags: Some(vec!["--json".to_string()]), handler: Handler::Usage });
        let (mut out, mut err, mut py) = (Vec::new(), Vec::new(), Fake::default());
        let args = os(&["shoot", "http://x/", "--json", "--dpr", "0"]);
        run(&args, &table, Some(log.as_os_str()), &mut out, &mut err, &mut py);
        assert_eq!(py.launched, vec![args], "the whole invocation, not a part of it");
        assert!(out.is_empty() && err.is_empty(), "the front wrote nothing of its own");
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "python\n");
        std::fs::remove_dir_all(log.parent().unwrap()).unwrap();
    }

    #[test]
    fn with_the_log_unset_nothing_is_written() {
        let log = scratch_log("unset");
        let (mut out, mut err, mut py) = (Vec::new(), Vec::new(), Fake::default());
        run(&os(&["bogus"]), &root_on_python(), None, &mut out, &mut err, &mut py);
        assert!(!log.exists());
        std::fs::remove_dir_all(log.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_python_that_cannot_be_found_is_a_named_failure_and_no_stamp() {
        let log = scratch_log("noprep");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut py = Fake { fail_prepare: true, ..Fake::default() };
        let code = run(&os(&["bogus"]), &root_on_python(), Some(log.as_os_str()), &mut out, &mut err, &mut py);
        assert_eq!(code, 127);
        assert!(py.launched.is_empty());
        assert!(!log.exists(), "nothing answered, so nothing is stamped");
        assert_eq!(String::from_utf8(err).unwrap(), "iris: no python\n");
        std::fs::remove_dir_all(log.parent().unwrap()).unwrap();
    }

    fn said(argv: &[&str], spec: &str) -> String {
        explain(&os(argv), &conformance::table_from_spec(spec))
    }

    #[test]
    fn the_resolve_door_says_native_where_the_front_answers_and_python_where_a_table_entry_hands_over() {
        // every road to the Python is a table entry (`Why`): a `python` entry, a usage-only or `mcp` entry on a clean parse, a flag outside an entry's list
        assert_eq!(said(&["bogus"], "*=python"), "python: TableSaysPython");
        assert_eq!(said(&["shoot", "http://x/", "--json"], "shoot=python"), "python: TableSaysPython");
        assert_eq!(said(&["shoot", "http://x/", "--json"], "*=usage"), "python: NothingNativeToRun");
        assert_eq!(said(&["sessions", "--json"], "sessions=mcp"), "python: NothingNativeToRun");
        assert_eq!(said(&["shoot", "http://x/", "--json", "--dpr", "2"], "shoot=shoot:--json"), "python: FlagOutsideNativeSet(\"--dpr\")");
        // and the front answers itself: a usage error and `-h` under a usage-only table, a forced native failure, the shipped table, a flag inside the list
        assert_eq!(said(&["shoot", "--bogus"], "*=usage"), "native");
        assert_eq!(said(&["-h"], "*=usage"), "native");
        assert_eq!(said(&["shoot", "http://x/"], "shoot=fail"), "native");
        assert_eq!(said(&["bogus"], ""), "native");
        assert_eq!(said(&["shoot", "http://x/", "--json"], "shoot=shoot:--json+--out"), "native");
    }

    #[test]
    fn the_resolve_door_answers_the_front_level_verbs_and_the_native_server_without_running_them() {
        // `browser install` would download, `checks` would open a browser, `iris mcp` would hold stdin: none is run to be asked about, and none is the table's to hand over
        for argv in [&["browser", "install"][..], &["timeline"], &["checks", "run"], &["graduation", "status"]] {
            assert_eq!(said(argv, "*=python"), "native", "{argv:?}");
        }
        assert_eq!(explain(&os(&["mcp"]), &Table::shipped()), "native");
        assert_eq!(said(&["mcp"], "mcp=python"), "python: TableSaysPython");
        assert_eq!(said(&["mcp"], "*=usage"), "python: NothingNativeToRun");
        assert_eq!(said(&["mcp", "--bogus"], "mcp=python,*=usage"), "native", "a usage error is the front's, whoever the entry names");
    }

    #[test]
    fn a_release_table_ignores_the_route_variable() {
        // `table_for_build` reads the variable only in a conformance build; in this (feature-off) test build it must not.
        if !CONFORMANCE_BUILD {
            // were the variable read, `*=python` would make every entry the Python's and `*=usage` every entry a usage-only one
            for spec in ["*=python", "*=usage", "(root)=python"] {
                let t = table_for_build(Some(OsStr::new(spec)));
                for p in crate::grammar::PARSERS {
                    assert_eq!(t.get(p.path), Table::shipped().get(p.path), "{spec}: {:?}", p.path);
                }
            }
            assert_eq!(table_for_build(None).get(""), Some(&Route::Native { flags: None, handler: Handler::Usage }));
        }
    }

    #[test]
    fn help_and_the_root_are_answered_by_the_front_with_no_python_looked_for_and_a_stamp_that_says_rust() {
        // P8-48c stage 2: the shipped table's launcher is never asked for anything an invocation of the root or `-h` needs
        for (argv, code) in [(&["-h"][..], 0), (&["shoot", "--help"], 0), (&["media", "remux", "x", "y", "--he"], 0), (&["bogus"], 2), (&[], 2), (&["caf\u{e9}"], 2)] {
            let log = scratch_log("help");
            let (mut out, mut err, mut py) = (Vec::new(), Vec::new(), Fake::default());
            let got = run(&os(argv), &Table::shipped(), Some(log.as_os_str()), &mut out, &mut err, &mut py);
            assert_eq!(got, code, "{argv:?}");
            assert!(py.launched.is_empty() && py.prepared == 0, "{argv:?}: the Python was not even looked for");
            assert_eq!(std::fs::read_to_string(&log).unwrap(), "rust\n", "{argv:?}");
            assert_eq!(!out.is_empty(), argv.is_empty() || code == 0, "{argv:?}: help and the root's usage are on stdout, a usage error on stderr");
            std::fs::remove_dir_all(log.parent().unwrap()).unwrap();
        }
    }
}
