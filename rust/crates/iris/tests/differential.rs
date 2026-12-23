//! The parser, replayed against the real argparse.
//!
//! `tests/data/parse_differential.json` holds about 25,000 argv lists and what the FROZEN PYTHON's own parser did with each
//! (produced by `tests/front_grammar.py`, which runs `iris.cli.build_parser()` and records the deepest parser reached, the
//! flags taken, and either a clean parse, `-h`, a usage error with its exact message, or a group verb asked for nothing).
//! `tests/test_front_grammar.py` fails the gate when those answers are stale. Nothing here runs Python and nothing here is
//! typed by hand: a difference is a difference from the real oracle.

mod common;

use std::ffi::OsString;

use common::{parse, Json};
use iris_front::argparse::{self, Kind};
use iris_front::grammar::PARSERS;
use iris_front::route::{decide_with, Answer, Decision, Handler, Route, Table, Why};

fn corpus() -> Json {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/parse_differential.json")).expect("the corpus");
    parse(&text)
}

fn strings(j: &Json) -> Vec<String> {
    j.arr().iter().map(|s| s.str().to_string()).collect()
}

fn all_native() -> Table {
    let mut t = Table::shipped();
    for p in PARSERS {
        t.set(p.path, Route::Native { flags: None, handler: Handler::Usage });
    }
    t
}

#[test]
fn the_corpus_is_the_size_it_says_and_covers_every_kind_and_every_parser() {
    let doc = corpus();
    let meta = doc.get("meta").unwrap();
    let rows = doc.get("cases").unwrap().arr();
    assert_eq!(meta.get("cases").unwrap().as_usize(), rows.len());
    assert!(rows.len() >= 20_000, "{} cases", rows.len());
    let kinds = meta.get("kinds").unwrap();
    for k in ["ok", "help", "error", "usage"] {
        assert!(kinds.get(k).unwrap().as_usize() > 0, "no {k} case");
    }
    assert_eq!(meta.get("parsers").unwrap().as_usize(), PARSERS.len());
    let reached: std::collections::BTreeSet<String> = rows.iter().map(|r| r.arr()[2].str().to_string()).collect();
    for p in PARSERS {
        assert!(reached.contains(p.path), "no case reaches {:?}", p.path);
    }
}

#[test]
fn every_argv_parses_as_the_real_argparse_parsed_it() {
    let doc = corpus();
    let messages: Vec<String> = strings(doc.get("meta").unwrap().get("messages").unwrap());
    let mut failures: Vec<String> = Vec::new();
    for row in doc.get("cases").unwrap().arr() {
        let row = row.arr();
        let argv = strings(&row[0]);
        let want_kind = row[1].str();
        let want_path = row[2].str();
        let want_flags = strings(&row[3]);
        let got = argparse::parse(&argv);
        let mut problems = Vec::new();
        if got.path != want_path {
            problems.push(format!("path {:?}, want {want_path:?}", got.path));
        }
        if got.flags.iter().map(|s| s.to_string()).collect::<Vec<_>>() != want_flags {
            problems.push(format!("flags {:?}, want {want_flags:?}", got.flags));
        }
        match (&got.kind, want_kind) {
            (Kind::Ok, "ok") | (Kind::Help, "help") | (Kind::Version, "version") => {}
            (Kind::GroupUsage { prog }, "usage") => {
                if *prog != row[4].str() {
                    problems.push(format!("usage of {prog:?}, want {:?}", row[4].str()));
                }
            }
            (Kind::Error { prog, message }, "error") => {
                let want_message = &messages[usize::try_from(row[5].as_usize()).unwrap()];
                if *prog != row[4].str() || message != want_message {
                    problems.push(format!("error from {prog:?}: {message:?}, want from {:?}: {want_message:?}", row[4].str()));
                }
            }
            (got_kind, _) => problems.push(format!("kind {got_kind:?}, want {want_kind}")),
        }
        if !problems.is_empty() {
            failures.push(format!("{argv:?}: {}", problems.join("; ")));
        }
    }
    assert!(failures.is_empty(), "{} of the corpus differ from the real argparse, first 15:\n{}", failures.len(), failures.iter().take(15).cloned().collect::<Vec<_>>().join("\n"));
}

/// What the front must answer for one row that is not a clean parse: the bytes the REAL argparse wrote (help: the text it recorded in `meta.helps`; usage: the
/// parser's usage on stdout; error: the usage block, then `prog: error: message`, in UTF-8 whatever the message holds) and the exit code. `None` for an `ok` row.
fn wanted(row: &[Json], messages: &[String], helps: &[String]) -> Option<Answer> {
    let usage_of = |prog: &str| PARSERS.iter().find(|p| p.prog == prog).unwrap().usage;
    match row[1].str() {
        "help" => Some(Answer { stdout: helps[row[5].as_usize()].clone(), stderr: String::new(), code: 0 }),
        // `--version` (2026-12-19, an addition to the frozen parsers): the program name and the crate's version, exit 0
        "version" => Some(Answer { stdout: format!("iris {}\n", env!("CARGO_PKG_VERSION")), stderr: String::new(), code: 0 }),
        "usage" => Some(Answer { stdout: usage_of(row[4].str()).to_string(), stderr: String::new(), code: 2 }),
        "error" => {
            let prog = row[4].str();
            Some(Answer { stdout: String::new(), stderr: format!("{}{prog}: error: {}\n", usage_of(prog), messages[row[5].as_usize()]), code: 2 })
        }
        _ => None,
    }
}

/// THE INTENDED DIFFERENCES in help text (`conformance/ALLOWED-DIFFERENCES.md`, `help-says-what-is-withheld`): the recorded parser's text of two options, and what the front says instead.
const HELP_CHANGES: [(&str, &str); 2] = [
    ("  --repo REPO           film a PROFILED app: iris resolves the route, starts\n                        the dev server if the profile says how and nothing is\n                        listening, and signs in if the profile has a login.\n                        The sign-in is filmed BEHIND A SHIELD, so the\n                        keystrokes never reach the file.\n", "  --repo REPO           film a PROFILED app: iris resolves the route, starts\n                        the dev server if the profile says how and nothing is\n                        listening, and signs in if the profile has a login.\n                        The sign-in is filmed BEHIND A SHIELD, so the\n                        keystrokes never reach the file. A screenplay that\n                        types into a password field is filmed behind it too,\n                        until the page loads again.\n"),
    ("  --text TEXT           for the dialog verb: the text a PROMPT takes when\n                        accepted\n", "  --text TEXT           for the dialog verb: the text a PROMPT takes when\n                        accepted; iris never saves it in a flow\n"),
];

/// The corpus's help texts with exactly those changes applied; each must be found, so a change that stops applying fails here.
fn helps_of(doc: &Json) -> Vec<String> {
    let mut helps: Vec<String> = strings(doc.get("meta").unwrap().get("helps").unwrap());
    for (old, new) in HELP_CHANGES {
        let mut applied = 0;
        for h in &mut helps {
            if h.contains(old) {
                *h = h.replace(old, new);
                applied += 1;
            }
        }
        assert_eq!(applied, 1, "{old:?} is in exactly one recorded help text");
    }
    helps
}

#[test]
fn the_corpus_carries_the_text_of_every_help_row_and_the_grammar_embeds_exactly_those_texts() {
    // P8-48c: the generator asserts every help row's stdout is its deepest parser's `format_help()`, and records the text; here the texts the front embeds are the ones the real parser printed,
    // one per parser (37), so a help file somebody edited, or a parser whose help no row reaches, fails by name
    let doc = corpus();
    let helps = helps_of(&doc);
    assert_eq!(helps.len(), PARSERS.len(), "one recorded help text per parser");
    for p in PARSERS {
        assert!(helps.iter().any(|h| h == p.help), "the help of {:?} is not a text the real parser printed", p.prog);
        assert!(p.help.starts_with(p.usage), "{:?}: a help text opens with its usage block", p.prog);
        assert!(p.help.ends_with('\n') && !p.help.ends_with("\n\n"), "{:?}", p.prog);
    }
    let help_rows = doc.get("cases").unwrap().arr().iter().filter(|r| r.arr()[1].str() == "help").count();
    assert!(help_rows > 1000, "{help_rows} help rows");
}

#[test]
fn a_native_table_answers_exactly_what_the_python_printed() {
    let doc = corpus();
    let messages: Vec<String> = strings(doc.get("meta").unwrap().get("messages").unwrap());
    let helps: Vec<String> = helps_of(&doc);
    let table = all_native();
    let (mut native, mut helped, mut non_ascii) = (0usize, 0usize, 0usize);
    // a group verb's usage reaps first (`cli.main`): counted here, never run over the registry of the box this test runs on
    let reaped = std::cell::Cell::new(0usize);
    let mut group_usages = 0usize;
    for row in doc.get("cases").unwrap().arr() {
        let row = row.arr();
        let argv: Vec<OsString> = strings(&row[0]).into_iter().map(OsString::from).collect();
        let decision = decide_with(&argv, &table, &|| reaped.set(reaped.get() + 1));
        match wanted(row, &messages, &helps) {
            Some(want) => {
                // since P8-48c stage 2 every one of these is the front's, a message with a character outside ASCII and `-h` included
                if row[1].str() == "help" {
                    helped += 1;
                } else if !want.stderr.is_ascii() {
                    non_ascii += 1;
                }
                if row[1].str() == "usage" && !row[2].str().is_empty() {
                    // a group verb given no sub-verb: `cli.main` reaps expired sessions before it prints this; since P8-34 the reaper is native, so the front reaps and answers
                    group_usages += 1;
                }
                assert_eq!(decision, Decision::Native(want), "{argv:?}");
                native += 1;
            }
            None => assert_eq!(decision, Decision::Python(Why::NothingNativeToRun), "{argv:?}"),
        }
    }
    assert!(group_usages > 0, "no group verb without a sub-verb in the corpus");
    assert_eq!(reaped.get(), group_usages, "every group usage reaped once, and nothing else did (a help reaps nothing)");
    assert!(native > 10_000, "only {native} native answers");
    assert!(helped > 1000, "only {helped} help rows");
    assert!(non_ascii > 0, "no non-ASCII message in the corpus: the UTF-8 answer is untested");
}

#[test]
fn the_shipped_table_answers_every_help_usage_and_error_row_itself_and_hands_nothing_to_python() {
    // P8-48c: not the all-`usage` table above but the one a release build ships. A clean parse RUNS a verb and is not decided here; every other row is the front's answer, byte for byte what the
    // real argparse printed, so no `-h`, no usage error and no non-ASCII message is left to the frozen Python
    let doc = corpus();
    let messages: Vec<String> = strings(doc.get("meta").unwrap().get("messages").unwrap());
    let helps: Vec<String> = helps_of(&doc);
    let table = Table::shipped();
    let mut checked = 0usize;
    for row in doc.get("cases").unwrap().arr() {
        let row = row.arr();
        let Some(want) = wanted(row, &messages, &helps) else { continue };
        let argv: Vec<OsString> = strings(&row[0]).into_iter().map(OsString::from).collect();
        assert_eq!(decide_with(&argv, &table, &|| {}), Decision::Native(want), "{argv:?}");
        checked += 1;
    }
    assert!(checked > 15_000, "only {checked} rows checked");
}

#[test]
fn the_grammar_is_the_cli_json_the_contract_recorded() {
    // `conformance/contract/cli.json` is the contract's own record of the parser tree (P8-06); the generated grammar must say
    // the same about how many parsers and how many option strings there are.
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../conformance/contract/cli.json")).expect("the contract");
    let cli = parse(&text);
    let counts = cli.get("meta").unwrap().get("counts").unwrap();
    assert_eq!(counts.get("parsers_including_root").unwrap().as_usize(), PARSERS.len());
    // `--version` on the root is an addition to the parsers the contract recorded, so it is not one of the occurrences it counts
    let options: usize = PARSERS.iter().flat_map(|p| p.args.iter()).filter(|a| !a.strings.is_empty() && a.dest != "help" && a.dest != "version").map(|a| a.strings.len()).sum();
    assert_eq!(counts.get("flag_occurrences").unwrap().as_usize(), options);
    let positionals: usize = PARSERS.iter().flat_map(|p| p.args.iter()).filter(|a| a.strings.is_empty() && a.nargs != iris_front::model::Nargs::Parser).count();
    assert_eq!(counts.get("positional_arguments").unwrap().as_usize(), positionals);
}
