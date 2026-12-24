//! P8-48c, the Done-when of the row: "a test walks the shipped routing table and every hand-over reason in the front and fails on one that still runs the frozen Python and is not named in
//! this row". Four parts, each a way the shipped front could still reach the Python:
//!
//! 1. THE TABLE. The shipped table has no `python` entry, every parser of the grammar has a native entry that answers EVERY flag of its parser, and a usage-only entry exists only on the root and
//!    the group parsers (which never parse clean). The browser discovery is the installed build's for every verb at once.
//! 2. THE CORPUS. Every one of the ~25,000 recorded argv resolves ([`iris_front::route::resolve`], the pure half of the decision: nothing runs) to a native answer or a native verb to run, never to
//!    the Python.
//! 3. THE SOURCE. Four scans over `iris/src` and `iris-media/src`, and what they prove is narrower than "the Python cannot be started": they prove where the front's OWN code reads the Python's
//!    path and starts a process, and they pin each start it makes through another crate's helper to the program that helper is given.
//!    (a) Every place the front's sources can obtain the located Python's path, hold its launcher or end the process in an `exec` (a `Decision::Python(`, a `HandOver`, the launcher and its trait,
//!    the layout search in BOTH spellings `locate_from(` and `locate_with(`, the checkout's root `checkout()`, an `exec` in any form) is named in
//!    `NAMED` below as `[named: <path> <token>]` with its reason, and every such name is still a real hit: a new hand-over fails here until it is named, and a name that outlived
//!    its code fails too. The tokens are text, so (a2) the lexed production code is read for the NAMES of the layout search, the checkout's root and `probe_shell`: one imported under another name
//!    (`use ... as`), re-exported (`pub use`) or used as a value is a fault, since each would hide the paren the text token needs (`checkout` is also a local and a field, so only the path form
//!    `doctor::checkout` that is not called counts; a bare use of the imported function as a value is the one spelling left unseen).
//!    (b) DIRECT STARTS, structurally: the production code (the lexed tokens, comments and strings out of the way, the `#[cfg(test)]` thing removed by [`end_of_thing`]) of every front module
//!    starts nothing itself, with `Command`, `Supervisor`, a C call, `.spawn(` or `exec`, except in the five named launch sites, and a launch site that is not the Python's launcher names a fixed
//!    program by a string literal (`git`, `lsof`). A path built any way (`locate_with`, `checkout()?.join("bin").join("iris")`, a literal) has no DIRECT start to be given to outside the launcher.
//!    (b2) STARTS THROUGH ANOTHER CRATE are not seen by (b), and the scan does not pretend to: `probe_shell` (runs `PATH --version`), `Browser::launch` with `LaunchOptions::new`, and
//!    `servers::start` take the program they start. Each call is named in `PATH_STARTERS` with the argument that is the program and what it is (a browser, or the dev server a profile declares),
//!    so a call added, moved or given another argument is red until it is judged. That judgement is made AT THE PATH SOURCE, not at the call: a path to the Python reaches one of these only through
//!    a name (a) or (a2) holds, and the table's descriptions are read by a person, not checked against the code. A start made inside another crate with a path it reads for itself (the ritual,
//!    the browser and the media crates' own launches) is outside every scan of this file.
//!    (c) The scans are themselves held on text: each shape that would slip past a token list (the other spelling of the layout search, a spawn of the checkout's `bin/iris`, the function form of
//!    `CommandExt::exec`, an alias of `Command`, a call hidden after a `//` inside a string, one placed after a `#[cfg(test)]` module, a `#[cfg(test)]` field, arm, variant or statement before
//!    the production code, an alias or a re-export of a watched name) is a snippet the scan must flag, and a test module must not.
//!    The one exception the row names for the table is the conformance build's `IRIS_ROUTE_TABLE` (P8-56 retires it with the Python).
//! 4. THE RUN. One argv per input the row's inventory lists, and one call of every MCP tool, run through the SHIPPED front with a sentinel as the frozen Python: the sentinel never runs, every stamp
//!    is `rust`, and what each answers is what the row says it answers.
#![cfg(unix)]

mod common;
mod support;

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use common::parse;
use iris_front::argparse;
use iris_front::grammar::PARSERS;
use iris_front::model::Action;
use iris_front::route::{resolve, Handler, Resolution, Route, Table, Why, SHIPPED};
use support::{base_env, os, run, scratch, sentinel_ran, shipped_binary, stamps, tree, with, Tree};

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// 1. the table
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

#[test]
fn the_shipped_table_has_no_python_entry_and_answers_every_flag_of_every_parser() {
    assert!(SHIPPED.iter().all(|(_, who)| *who != "python"), "no line of the written-out table says python");
    let table = Table::shipped();
    assert_eq!(table.paths().count(), PARSERS.len(), "one entry for each parser of the grammar");
    for p in PARSERS {
        let route = table.get(p.path).unwrap_or_else(|| panic!("{:?} has no entry", p.path));
        let Route::Native { handler, .. } = route else { panic!("{:?} is {route:?}, not a native entry", p.path) };
        // a usage-only entry is the entry of a parser that has no clean parse (the root and the group verbs: an argv that reaches them stops at a sub-verb or at its usage)
        let is_group = p.args.iter().any(|a| a.action == Action::Parser);
        assert_eq!(matches!(handler, Handler::Usage), is_group, "{:?}: `usage` is the entry of a group parser and of nothing else", p.path);
        if !is_group {
            assert!(route.answers_every_invocation_of(p.path), "{:?}: the entry does not answer every flag of its parser ({route:?})", p.path);
        }
    }
    // the discovery of the installed build is on for doctor and every verb together
    assert_eq!(table.browser_discovery(), iris_browser::discover::Mode::Installed);
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// 2. the corpus
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

#[test]
fn every_recorded_argv_resolves_without_the_python() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/parse_differential.json")).expect("the corpus");
    let doc = parse(&text);
    let rows = doc.get("cases").unwrap().arr();
    assert!(rows.len() >= 20_000, "{} argv", rows.len());
    let table = Table::shipped();
    let (mut answered, mut runs, mut groups, mut served) = (0usize, 0usize, 0usize, 0usize);
    let mut python: Vec<String> = Vec::new();
    for row in rows {
        let words: Vec<String> = row.arr()[0].arr().iter().map(|s| s.str().to_string()).collect();
        let argv: Vec<OsString> = words.iter().map(OsString::from).collect();
        match resolve(&argv, &table) {
            // THE ONE CLEAN PARSE THE TABLE DOES NOT RUN: `iris mcp` is the server loop, which `mcp::intercept` serves BEFORE the table is read for an answer (a conformance table that moves the entry
            // off `mcp` makes `intercept` decline, and then the entry is the Python's by the table's own word). The shipped entry is the server's, which is what is held here
            Resolution::Python(Why::NothingNativeToRun) if argparse::parse(&words).path == "mcp" && matches!(table.get("mcp"), Some(Route::Native { handler: Handler::Mcp, .. })) => served += 1,
            Resolution::Python(why) => python.push(format!("{argv:?}: {why:?}")),
            Resolution::Answered(_) => answered += 1,
            Resolution::Group { .. } => groups += 1,
            Resolution::Run { .. } => runs += 1,
        }
    }
    assert!(python.is_empty(), "{} argv reach the Python through the shipped table; first: {:?}", python.len(), python.iter().take(5).collect::<Vec<_>>());
    assert_eq!(answered + runs + groups + served, rows.len());
    assert!(served >= 1, "the corpus holds a clean `iris mcp`");
    assert!(answered > 1000 && runs > 1000 && groups >= 3, "the corpus exercises every way out: {answered} answered, {runs} to run, {groups} groups");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// 3. the source
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// What can hand an invocation to the frozen Python, or read the tree it sits in: the decision itself, the old hand-over word, the launcher and its trait, the layout search in both of its
/// spellings (`locate_from` takes the running binary, `locate_with` takes a uid too and is public), the checkout's root `doctor::checkout()` (which holds a `locate_from` and returns the path the
/// launcher would run), and an `exec` in any form (the method, and the function form `CommandExt::exec(&mut command)`, and the C ones).
const TOKENS: &[&str] = &["Decision::Python(", "HandOver", "RealPython", "PythonLauncher", "locate_from(", "locate_with(", "checkout()", ".exec()", "::exec(", "execv(", "execve(", "execvp(", "posix_spawn(", "fexecve("];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// WHAT STILL REACHES THE FROZEN PYTHON, named, each with why. It is the "row" the scan below is held to (it used to be a row of a design document, and is a constant now
/// so that the test needs no file outside the source tree): `[named: <path> <token>]` is one source file and one token of [`TOKENS`], and the reason is why it cannot be removed.
const NAMED: &[(&str, &str)] = &[
    ("iris/src/route.rs Decision::Python(", "the three table entries (`python`, a flag outside an entry's list, a usage-only or `mcp` entry) exist only in a conformance build's row-scoped table (`IRIS_ROUTE_TABLE`) and in the shipped table's `iris mcp` on a platform with no server loop, where `Why::NothingNativeToRun` is the one reason left"),
    ("iris/src/lib.rs Decision::Python(", "`run` execs the launcher for that decision and nothing else"),
    ("iris/src/lib.rs PythonLauncher", "`run` execs the launcher for that decision and nothing else"),
    ("iris/src/mcp/mod.rs Decision::Python(", "the MCP server's one-shot tools run a child Python for the same decision (a conformance build's `mcp=python`-style table entries), never for an argv"),
    ("iris/src/mcp/mod.rs RealPython", "the MCP server's child, as above"),
    ("iris/src/mcp/mod.rs PythonLauncher", "the MCP server's child, as above"),
    ("iris/src/main.rs RealPython", "the launcher itself, found by layout and trusted by ownership"),
    ("iris/src/handoff.rs RealPython", "the launcher itself, found by layout and trusted by ownership"),
    ("iris/src/handoff.rs PythonLauncher", "the launcher itself, found by layout and trusted by ownership"),
    ("iris/src/handoff.rs .exec()", "the launcher itself: the one `exec` that replaces the front"),
    ("iris/src/handoff.rs locate_from(", "a READER of the tree the Python sits in (the layout search), not a run of it"),
    ("iris/src/doctor.rs locate_from(", "`doctor`'s `checkout()` holds the layout search: a reader of the tree, not a run of it"),
    ("iris/src/handoff.rs locate_with(", "the same search with the uid it judges ownership against (`locate_from` calls it with the running user's; public so the tests can name another uid), and the other spelling a hand-over could use"),
    ("iris/src/doctor.rs checkout()", "the checkout's root found by that search (`doctor::checkout`, returning the path the launcher would run beside); `None` outside a conformance build"),
    ("iris/src/cut_cli.rs checkout()", "reads a directory under the checkout (`iris/vendor/`) and starts nothing"),
    ("iris/src/side_cli.rs checkout()", "reads a directory under the checkout and starts nothing"),
    ("iris/src/mcp/acting.rs checkout()", "reads a directory under the checkout (the root an upload's judge is given) and starts nothing"),
    ("iris/src/mcp/shared.rs checkout()", "reads a directory under the checkout and starts nothing"),
    ("iris/src/session_cli.rs checkout()", "reads a directory under the checkout (`flows/`) and starts nothing"),
    ("iris/src/verbs.rs checkout()", "reads a directory under the checkout (`flows/`) and starts nothing"),
    ("iris/src/verify_cli.rs checkout()", "reads a directory under the checkout (`flows/`) and starts nothing"),
];

/// [`NAMED`] as the text the scan searches: one `[named: <path> <token>] <reason>` line per name.
fn the_row() -> String {
    NAMED.iter().map(|(name, why)| format!("[named: {name}] {why}\n")).collect()
}

/// Every front source: `(name relative to rust/crates, text)`.
fn front_sources() -> Vec<(String, String)> {
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    sources(&crates.join("iris/src"), &mut files);
    sources(&crates.join("iris-media/src"), &mut files);
    files.sort();
    files.iter().map(|f| (f.strip_prefix(&crates).unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(f).unwrap())).collect()
}

/// The tokens of `TOKENS` a text holds, as written (comments and strings included: a mention is a hit, so the row says why it is there).
fn token_hits(text: &str) -> Vec<&'static str> {
    TOKENS.iter().copied().filter(|t| text.contains(t)).collect()
}

// A lexer for the structural scan: enough of Rust to find identifiers and string literals with comments, strings and test modules out of the way.

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Punct(char),
}

fn lex(src: &str) -> Vec<Tok> {
    let b: Vec<char> = src.chars().collect();
    let (mut i, mut out) = (0usize, Vec::new());
    let is_start = |c: char| c.is_alphabetic() || c == '_';
    let is_body = |c: char| c.is_alphanumeric() || c == '_';
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && b.get(i + 1) == Some(&'*') {
            let mut depth = 1;
            i += 2;
            while i < b.len() && depth > 0 {
                if b[i] == '/' && b.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == '*' && b.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if c == '"' || (c == 'b' && b.get(i + 1) == Some(&'"')) {
            i += if c == 'b' { 2 } else { 1 };
            let mut text = String::new();
            while i < b.len() && b[i] != '"' {
                if b[i] == '\\' && i + 1 < b.len() {
                    text.push(b[i]);
                    i += 1;
                }
                text.push(b[i]);
                i += 1;
            }
            i += 1;
            out.push(Tok::Str(text));
        } else if (c == 'r' || (c == 'b' && b.get(i + 1) == Some(&'r'))) && {
            let mut j = i + if c == 'b' { 2 } else { 1 };
            while b.get(j) == Some(&'#') {
                j += 1;
            }
            b.get(j) == Some(&'"')
        } {
            let mut j = i + if c == 'b' { 2 } else { 1 };
            let mut hashes = 0;
            while b[j] == '#' {
                hashes += 1;
                j += 1;
            }
            j += 1;
            let close: Vec<char> = std::iter::once('"').chain(std::iter::repeat_n('#', hashes)).collect();
            let mut text = String::new();
            while j < b.len() && b[j..].len() >= close.len() && b[j..j + close.len()] != close[..] {
                text.push(b[j]);
                j += 1;
            }
            i = j + close.len();
            out.push(Tok::Str(text));
        } else if c == '\'' {
            // a char literal ('x', '\n', '\u{..}') or a lifetime or label ('a)
            if b.get(i + 1) == Some(&'\\') {
                i += 3;
                while i < b.len() && b[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if b.get(i + 2) == Some(&'\'') {
                i += 3;
            } else {
                i += 1;
            }
        } else if is_start(c) {
            let start = i;
            while i < b.len() && is_body(b[i]) {
                i += 1;
            }
            out.push(Tok::Ident(b[start..i].iter().collect()));
        } else if c.is_ascii_digit() {
            while i < b.len() && (is_body(b[i]) || (b[i] == '.' && b.get(i + 1).is_some_and(char::is_ascii_digit))) {
                i += 1;
            }
        } else {
            out.push(Tok::Punct(c));
            i += 1;
        }
    }
    out
}

/// The tokens without the thing each `#[cfg(test)]` applies to, and nothing else. The attribute can sit on an item (`fn`, `mod`, `impl`, `use`, `const`, `let`), on a field or a parameter
/// (`calls: Vec<String>,`), on a variant, on a match arm (`0 => 1,`) and on a statement: [`end_of_thing`] says where each ends, so the next production item is never taken with it. `#[cfg(any(test,
/// ..))]` is NOT test-only and stays, and so does `#[cfg(all(test, ..))]` (kept whole: a thing kept by mistake is read, never hidden).
fn without_tests(toks: &[Tok]) -> Vec<Tok> {
    let attr = [Tok::Punct('#'), Tok::Punct('['), Tok::Ident("cfg".into()), Tok::Punct('('), Tok::Ident("test".into()), Tok::Punct(')'), Tok::Punct(']')];
    let (mut out, mut i) = (Vec::new(), 0);
    while i < toks.len() {
        if toks[i..].starts_with(&attr) {
            i = end_of_thing(toks, i + attr.len());
        } else {
            out.push(toks[i].clone());
            i += 1;
        }
    }
    out
}

/// The index just past the thing an attribute applies to, from the token after the attribute. Further attributes and a visibility come first; the keyword after them says whether it is an item (it
/// ends at its `;` or at the `}` that closes its first block, and its commas are its own) or a field, variant, arm or statement (it ends at a `,` or a `;` outside every bracket, or just before the
/// `}`, `)` or `]` that closes what holds it). A block that closes the thing is followed by what still belongs to it: a `;`, a `,`, a method call, a `?`, an `else`, an arm's `=>`. A comma inside the
/// generic arguments of a field's type does not end it. Two shapes keep MORE than they should and never less (a `where` clause with a const generic in braces, an arm whose guard follows a struct
/// pattern): a thing kept by mistake is read by the scan, a thing removed by mistake would hide one.
fn end_of_thing(toks: &[Tok], mut i: usize) -> usize {
    while toks.get(i) == Some(&Tok::Punct('#')) && toks.get(i + 1) == Some(&Tok::Punct('[')) {
        i += 1;
        let mut depth = 0;
        while i < toks.len() {
            match toks[i] {
                Tok::Punct('[') => depth += 1,
                Tok::Punct(']') => {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    let mut head = i;
    if toks.get(head) == Some(&Tok::Ident("pub".into())) {
        head += 1;
        if toks.get(head) == Some(&Tok::Punct('(')) {
            while head < toks.len() && toks[head] != Tok::Punct(')') {
                head += 1;
            }
            head += 1;
        }
    }
    const ITEMS: &[&str] = &["fn", "const", "static", "unsafe", "async", "extern", "mod", "impl", "struct", "enum", "trait", "union", "type", "use", "macro_rules", "let"];
    let item = matches!(toks.get(head), Some(Tok::Ident(w)) if ITEMS.contains(&w.as_str()));
    let field = !item && matches!(toks.get(head), Some(Tok::Ident(_))) && toks.get(head + 1) == Some(&Tok::Punct(':')) && toks.get(head + 2) != Some(&Tok::Punct(':'));
    let (mut depth, mut angle) = (0usize, 0usize);
    while i < toks.len() {
        match &toks[i] {
            Tok::Punct('{' | '(' | '[') => depth += 1,
            Tok::Punct(close @ ('}' | ')' | ']')) => {
                if depth == 0 {
                    // the thing was the last of what holds it
                    return i;
                }
                depth -= 1;
                if depth == 0 && *close == '}' {
                    match toks.get(i + 1) {
                        Some(Tok::Punct(';')) => return i + 2,
                        Some(Tok::Punct(',')) if !item => return i + 2,
                        Some(Tok::Punct('.' | '?')) => {}
                        Some(Tok::Ident(w)) if w == "else" => {}
                        Some(Tok::Punct('=')) if !item => {}
                        _ => return i + 1,
                    }
                }
            }
            Tok::Punct(';') if depth == 0 => return i + 1,
            Tok::Punct(',') if depth == 0 && !item && angle == 0 => return i + 1,
            Tok::Punct('<') if field && depth == 0 => angle += 1,
            Tok::Punct('>') if field && depth == 0 && angle > 0 && !matches!(toks[i - 1], Tok::Punct('-' | '=')) => angle -= 1,
            _ => {}
        }
        i += 1;
    }
    i
}

/// What a module's production code does about starting a process and naming the Python's file.
#[derive(Debug, Default, PartialEq, Eq)]
struct Starts {
    /// The identifiers that start or replace a process: `Command` (and so `std::process::Command`, `use ... as`, `CommandExt`), `Containment` (what `iris_os::spawn::spawn` is given), a method `.spawn`, `exec` in any form and the C calls.
    idents: std::collections::BTreeSet<String>,
    /// The first argument of each `Command::new(`: `Some(literal)` when it is a string literal, `None` when it is any other expression (a path somebody built).
    programs: Vec<Option<String>>,
    /// A string that spells the Python's file: `bin/iris`, or the component `"bin"` a path to it is joined from.
    spells_the_python: bool,
}

fn starts(text: &str) -> Starts {
    const IDENTS: &[&str] = &["Command", "CommandExt", "Supervisor", "Containment", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "fexecve", "posix_spawn", "posix_spawnp", "fork", "vfork", "popen", "system"];
    let toks = without_tests(&lex(text));
    let mut found = Starts::default();
    for (i, t) in toks.iter().enumerate() {
        match t {
            Tok::Ident(name) if IDENTS.contains(&name.as_str()) => {
                found.idents.insert(name.clone());
                if name == "Command" && toks.get(i + 1) == Some(&Tok::Punct(':')) && toks.get(i + 2) == Some(&Tok::Punct(':')) && toks.get(i + 3) == Some(&Tok::Ident("new".into())) && toks.get(i + 4) == Some(&Tok::Punct('(')) {
                    found.programs.push(match toks.get(i + 5) {
                        Some(Tok::Str(s)) if toks.get(i + 6) == Some(&Tok::Punct(')')) => Some(s.clone()),
                        _ => None,
                    });
                }
            }
            // a METHOD `.spawn(`, which is how a `Command` or a `Supervisor` starts one (`thread::spawn(` is a path call and starts no process), and `exec` called, as a method or as the function form
            // `CommandExt::exec(&mut c)` (a field or a binding named `exec` is not a call)
            Tok::Ident(name) if ((name == "spawn" && i > 0 && toks[i - 1] == Tok::Punct('.')) || (name == "exec" && i > 0 && matches!(toks[i - 1], Tok::Punct('.' | ':')))) && toks.get(i + 1) == Some(&Tok::Punct('(')) => {
                found.idents.insert(name.clone());
            }
            Tok::Str(s) if s.contains("bin/iris") || s == "bin" => found.spells_the_python = true,
            _ => {}
        }
    }
    found
}

/// Tokens as text, for a table: names and literals spaced where two would run together, punctuation as written (`&exec`, `binary.as_os_str()`, `world.exe`).
fn render(toks: &[Tok]) -> String {
    let (mut out, mut word) = (String::new(), false);
    for t in toks {
        match t {
            Tok::Ident(n) => {
                if word {
                    out.push(' ');
                }
                out.push_str(n);
                word = true;
            }
            Tok::Str(x) => {
                if word {
                    out.push(' ');
                }
                out.push_str(&format!("{x:?}"));
                word = true;
            }
            Tok::Punct(c) => {
                out.push(*c);
                word = false;
            }
        }
    }
    out
}

/// Every call of a path that ends in `path` (`["servers", "start"]` is `servers::start(..)` and `iris_ritual::servers::start(..)`; a one-segment path is that name under any prefix) in the
/// production code of `text`, each as the rendered text of its arguments.
fn calls_of(text: &str, path: &[&str]) -> Vec<Vec<String>> {
    let toks = without_tests(&lex(text));
    let last = path.len() - 1;
    let mut found = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        if *t != Tok::Ident(path[last].to_string()) || toks.get(i + 1) != Some(&Tok::Punct('(')) {
            continue;
        }
        let mut at = i;
        let mut whole = true;
        for seg in path[..last].iter().rev() {
            if at >= 3 && toks[at - 1] == Tok::Punct(':') && toks[at - 2] == Tok::Punct(':') && toks[at - 3] == Tok::Ident((*seg).to_string()) {
                at -= 3;
            } else {
                whole = false;
                break;
            }
        }
        if !whole {
            continue;
        }
        let (mut args, mut current, mut depth, mut j) = (Vec::new(), Vec::new(), 0usize, i + 2);
        while j < toks.len() {
            match &toks[j] {
                Tok::Punct('(' | '[' | '{') => {
                    depth += 1;
                    current.push(toks[j].clone());
                }
                Tok::Punct(')' | ']' | '}') => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    current.push(toks[j].clone());
                }
                Tok::Punct(',') if depth == 0 => args.push(render(&std::mem::take(&mut current))),
                other => current.push(other.clone()),
            }
            j += 1;
        }
        if !current.is_empty() {
            args.push(render(&current));
        }
        found.push(args);
    }
    found
}

/// The functions whose NAME is the path source (the layout search, the checkout's root) and the one that takes a path and starts it (`probe_shell`). A use of one that is not a call (`let f =
/// checkout;`, a `use ... as` alias, a `pub use` re-export) is a way to reach it without the paren the token scan looks for, so the lexed code is read for the NAME: each is a fault.
const WATCHED_FUNCTIONS: &[&str] = &["locate_from", "locate_with", "checkout", "probe_shell"];
/// The modules and types whose function starts a process (`servers::start`, `Browser::launch`, `LaunchOptions::new`): renamed or re-exported in a `use`, the call no longer reads `servers::start(`.
const WATCHED_PATHS: &[&str] = &["servers", "Browser", "LaunchOptions"];

fn spelling_faults(text: &str) -> Vec<String> {
    let toks = without_tests(&lex(text));
    let mut faults = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        if toks[i] == Tok::Ident("use".into()) && !(i > 0 && toks[i - 1] == Tok::Punct('.')) {
            let end = toks[i..].iter().position(|t| *t == Tok::Punct(';')).map_or(toks.len(), |n| i + n);
            let public = i > 0 && (toks[i - 1] == Tok::Ident("pub".into()) || toks[i - 1] == Tok::Punct(')'));
            for k in i..end {
                let Tok::Ident(name) = &toks[k] else { continue };
                if !(WATCHED_FUNCTIONS.contains(&name.as_str()) || WATCHED_PATHS.contains(&name.as_str())) {
                    continue;
                }
                if toks.get(k + 1) == Some(&Tok::Ident("as".into())) {
                    faults.push(format!("`{name}` is imported under another name"));
                }
                if public {
                    faults.push(format!("`{name}` is re-exported"));
                }
            }
            i = end + 1;
            continue;
        }
        if let Tok::Ident(name) = &toks[i] {
            // `checkout` is also what a local and a field are called (`checkout: ...`, `let checkout = ..`, `world.checkout`), so it is a fault only where it is a PATH (`doctor::checkout`) that is not
            // called: a bare use of the imported function as a value is the one spelling left unseen (the import itself is read above)
            let qualified = i >= 2 && toks[i - 1] == Tok::Punct(':') && toks[i - 2] == Tok::Punct(':');
            if WATCHED_FUNCTIONS.contains(&name.as_str()) && toks.get(i + 1) != Some(&Tok::Punct('(')) && (qualified || name != "checkout") {
                faults.push(format!("`{name}` is named and not called"));
            }
        }
        i += 1;
    }
    faults
}

/// The helpers of OTHER crates that take the program they start (a path or a command), by path, and the position of the argument that names it: `servers::start(ctx, profile, timeout)` takes the
/// profile whose `start` it runs, the rest take the browser's path. `open_pipe` is here so that a front module that calls it is a fault until it is named.
const STARTERS: &[(&[&str], usize)] = &[(&["probe_shell"], 0), (&["Browser", "launch"], 0), (&["LaunchOptions", "new"], 0), (&["servers", "start"], 1), (&["open_pipe"], 0)];

/// Where the front starts a process THROUGH another crate (review L2): `(file, helper, the program argument as written, what it starts)`. The direct-start scan above cannot see these (`Command` is
/// in `iris-browser` and `iris-ritual`, not here), so each call is named with its argument and the program that argument is: a BROWSER (`chrome-headless-shell`, found by the discovery or
/// installed by `iris browser install`) or a DEV SERVER (the `start` command a profile declares). None is the located Python: a path to it can reach one of these only through a `locate_*`,
/// `checkout()` or `RealPython` the row names, and a name that is imported renamed or passed as a value is a fault of [`spelling_faults`]. A call added, moved or given another argument is a red here until
/// it is named.
const PATH_STARTERS: &[(&str, &str, &str, &str)] = &[
    ("iris/src/browser_cli.rs", "probe_shell", "binary.as_os_str()", "browser: the chrome-headless-shell `iris browser install` just installed (`outcome.binary`), run as `PATH --version`"),
    ("iris/src/cut_cli.rs", "probe_shell", "&exec", "browser: the chrome-headless-shell the discovery found (`Discovery::Found`), run as `PATH --version`"),
    ("iris/src/doctor.rs", "probe_shell", "exec", "browser: the chrome-headless-shell the discovery found (`Discovery::Found`), run as `PATH --version`"),
    ("iris/src/media_cli.rs", "probe_shell", "exec", "browser: the chrome-headless-shell the discovery found (`Discovery::Found`), run as `PATH --version`"),
    ("iris-media/src/cut/chrome.rs", "LaunchOptions::new", "world.exe", "browser: the chrome-headless-shell the caller's discovery found, the program of the launch just below"),
    ("iris-media/src/cut/chrome.rs", "Browser::launch", "&opts", "browser: the `opts` built from `LaunchOptions::new(world.exe, ..)`, headless, on a scratch profile and a network-blackholed resolver"),
    ("iris/src/serve.rs", "servers::start", "&profile", "dev server: the `start` command of the profile `iris serve REPO` names"),
    ("iris/src/record_cli.rs", "servers::start", "&dev", "dev server: the `start` command of the profile `iris record` was given, when nothing listens on it"),
    ("iris/src/sweep_cli.rs", "servers::start", "&dev", "dev server: the `start` command of a local profile `iris sweep` was given, when nothing listens on it"),
    ("iris/src/verify_cli.rs", "servers::start", "&dev", "dev server: the `start` command of a local profile `iris verify` was given, when nothing listens on it"),
];

/// Each start through another crate's helper of `text`: `(helper, the program argument)`.
fn path_starts(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (path, arg) in STARTERS {
        for args in calls_of(text, path) {
            found.push((path.join("::"), args.get(*arg).cloned().unwrap_or_else(|| "<no such argument>".to_string())));
        }
    }
    found.sort();
    found
}

/// The five places the front starts a process (production code), and what each starts: the launcher of the located Python (`Command::new(&path)`, with the `exec` that replaces the front on Unix),
/// the MCP server's child of the same decision, two fixed programs by name (`git`, `lsof`), and the media crate's supervised `ffmpeg` (the program is the located ffmpeg, never the Python: a path
/// to the Python reaches it only through the `locate_*`, `checkout()` and `RealPython` tokens above, which are named). Nothing else in `iris/src` or `iris-media/src` may start one DIRECTLY;
/// a start through another crate's helper is `PATH_STARTERS`'s.
const LAUNCH_SITES: &[(&str, &[&str], &[Option<&str>])] = &[
    ("iris/src/handoff.rs", &["Command", "CommandExt", "exec"], &[None]),
    ("iris/src/mcp/mod.rs", &["Command", "spawn"], &[None]),
    ("iris/src/doctor.rs", &["Command", "spawn"], &[Some("git")]),
    ("iris/src/verbs.rs", &["Command", "spawn"], &[Some("lsof")]),
    ("iris-media/src/ffmpeg/child.rs", &["Supervisor", "spawn"], &[]),
];

#[test]
fn every_place_the_front_can_reach_the_python_is_named_in_the_row_and_every_name_is_a_real_one() {
    let row = the_row();
    let mut hits: Vec<String> = Vec::new();
    for (name, text) in front_sources() {
        for token in token_hits(&text) {
            hits.push(format!("[named: {name} {token}]"));
        }
    }
    assert!(!hits.is_empty(), "the scan found nothing: it reads the wrong files");
    let unnamed: Vec<&String> = hits.iter().filter(|h| !row.contains(h.as_str())).collect();
    assert!(unnamed.is_empty(), "these reach the frozen Python and `NAMED` in this file does not name them (add `(\"<path> <token>\", \"<the reason>\")`): {unnamed:#?}");
    // and a name that no longer matches code is a stale claim
    let mut stale: Vec<String> = Vec::new();
    for at in row.match_indices("[named: ").map(|(i, _)| i) {
        let end = row[at..].find(']').map_or(row.len(), |i| at + i + 1);
        let marker = &row[at..end];
        if !hits.iter().any(|h| h == marker) {
            stale.push(marker.to_string());
        }
    }
    assert!(stale.is_empty(), "the row names these and no source holds them any more: {stale:#?}");
}

#[test]
fn no_front_module_starts_a_process_except_the_five_named_launch_sites_and_only_the_launcher_names_the_python() {
    let mut faults: Vec<String> = Vec::new();
    for (name, text) in front_sources() {
        let found = starts(&text);
        let site = LAUNCH_SITES.iter().find(|(n, _, _)| *n == name);
        let want_idents: Vec<&str> = site.map(|(_, i, _)| i.to_vec()).unwrap_or_default();
        let got_idents: Vec<&str> = found.idents.iter().map(String::as_str).collect();
        if got_idents != want_idents {
            faults.push(format!("{name}: starts or replaces a process with {got_idents:?}, the named launch sites allow {want_idents:?} here (`LAUNCH_SITES`)"));
        }
        let want_programs: Vec<Option<&str>> = site.map(|(_, _, p)| p.to_vec()).unwrap_or_default();
        let got_programs: Vec<Option<&str>> = found.programs.iter().map(Option::as_deref).collect();
        if got_programs != want_programs {
            faults.push(format!("{name}: `Command::new` is given {got_programs:?}, allowed here: {want_programs:?} (a path somebody built is the launcher's alone; any other is a fixed program named by a literal)"));
        }
        if found.spells_the_python && name != "iris/src/handoff.rs" {
            faults.push(format!("{name}: spells the Python's file (`bin/iris`, or a `\"bin\"` component) outside `handoff.rs`, the one module that finds it"));
        }
    }
    assert!(faults.is_empty(), "{faults:#?}");
    // the sites are real: each one is a front module that exists
    let names: Vec<String> = front_sources().into_iter().map(|(n, _)| n).collect();
    for (site, _, _) in LAUNCH_SITES {
        assert!(names.iter().any(|n| n == site), "{site} is no front module");
    }
}

#[test]
fn a_start_through_another_crates_helper_is_named_with_the_program_it_starts_and_none_is_renamed_or_passed_as_a_value() {
    let mut actual: Vec<(String, String, String)> = Vec::new();
    let mut faults: Vec<String> = Vec::new();
    for (name, text) in front_sources() {
        for (helper, arg) in path_starts(&text) {
            actual.push((name.clone(), helper, arg));
        }
        faults.extend(spelling_faults(&text).into_iter().map(|f| format!("{name}: {f}")));
    }
    actual.sort();
    let mut named: Vec<(String, String, String)> = PATH_STARTERS.iter().map(|(file, helper, arg, _)| ((*file).to_string(), (*helper).to_string(), (*arg).to_string())).collect();
    named.sort();
    assert_eq!(actual, named, "the starts through another crate's helper (file, helper, program argument) are not the ones `PATH_STARTERS` names: name each with the program it starts");
    for (file, helper, _, starts) in PATH_STARTERS {
        assert!(starts.starts_with("browser: ") || starts.starts_with("dev server: "), "{file} {helper}: a path starter starts a browser or a dev server, and says which: {starts}");
        assert!(!starts.to_lowercase().contains("python"), "{file} {helper}: no path starter starts the located Python: {starts}");
    }
    assert!(faults.is_empty(), "a name the scans watch is imported under another name, re-exported or used as a value (the call would no longer read as one): {faults:#?}");
}

/// The two scans of the path sources and the starters through other crates, shown on text: each shape that passes the paren-suffixed tokens or the direct-start scan is flagged, and the plain forms are not.
#[test]
fn the_spelling_and_helper_scans_flag_each_way_a_name_or_a_start_slips_past_the_tokens() {
    for (what, snippet) in [
        ("an alias of the layout search", "use crate::handoff::locate_with as find; fn f(e: &Path) { let p = find(e, 0).unwrap(); let _ = iris_browser::probe::probe_shell(p.as_os_str(), D, None); }"),
        ("an alias inside a group", "use crate::handoff::{locate_from as find, other};"),
        ("a re-export of the layout search", "pub use crate::handoff::locate_from;"),
        ("a crate-visible re-export of the checkout's root", "pub(crate) use crate::doctor::checkout;"),
        ("the checkout's root as a value", "fn f() { let g = crate::doctor::checkout; let _ = g(); }"),
        ("probe_shell under another name", "use iris_browser::probe::probe_shell as shell;"),
        ("the servers module under another name", "use iris_ritual::servers as s; fn f() { s::start(&c, &d, T); }"),
        ("the browser type under another name", "use iris_browser::Browser as B;"),
    ] {
        assert!(!spelling_faults(snippet).is_empty(), "{what}: not flagged");
    }
    // plain forms are not faults: an import by its own name and a call, the definition, and a test module that renames what it likes
    for snippet in [
        "use crate::handoff::locate_with; fn f(e: &Path) { locate_with(e, 0).unwrap(); }",
        "pub fn locate_from(exe: &Path) -> Option<PathBuf> { None }",
        "use iris_ritual::servers; fn f() { servers::start(&c, &d, T); }",
        "#[cfg(test)]\nmod tests { use crate::handoff::locate_with as find; fn t() { let g = checkout; } }",
    ] {
        assert!(spelling_faults(snippet).is_empty(), "{snippet}: {:?}", spelling_faults(snippet));
    }
    // the starters are found by their path, with the argument that names the program, and a name that only ends alike is not one
    assert_eq!(calls_of("fn f() { let p = iris_browser::probe::probe_shell(path.as_os_str(), probe::TIMEOUT, None); }", &["probe_shell"]), vec![vec!["path.as_os_str()", "probe::TIMEOUT", "None"]]);
    assert_eq!(path_starts("fn f() { let r = servers::start(&ctx, &dev, START_TIMEOUT); }"), vec![("servers::start".to_string(), "&dev".to_string())]);
    assert_eq!(path_starts("fn f() { let r = iris_ritual::servers::start(&ctx, &profile, t); }"), vec![("servers::start".to_string(), "&profile".to_string())]);
    assert_eq!(path_starts("fn f() { let b = Browser::launch(&opts).unwrap(); let o = LaunchOptions::new(world.exe, dir); }"), vec![("Browser::launch".to_string(), "&opts".to_string()), ("LaunchOptions::new".to_string(), "world.exe".to_string())]);
    assert_eq!(path_starts("fn f() { let o = open_pipe(prog, a); }"), vec![("open_pipe".to_string(), "prog".to_string())]);
    assert!(path_starts("fn f() { workers::start(&a, &b); thread::start(1, 2); }").is_empty(), "a start of another module is no `servers::start`");
    assert!(path_starts("#[cfg(test)]\nmod tests { fn t() { probe_shell(a, b, c); servers::start(&x, &y, z); } }").is_empty(), "a test module starts what it likes");
}

/// L1 (review round 2): the `#[cfg(test)]` stripping removes exactly the thing the attribute applies to, whatever it is, and never the production item after it. Each snippet has a production start AFTER
/// the attribute (`Command::new(p).spawn()`, which the scan must see) and, where the thing holds a start of its own, that one must NOT be seen.
#[test]
fn the_test_stripping_removes_the_thing_the_attribute_applies_to_and_never_the_next_item() {
    let production = "fn real(p: &Path) { Command::new(p).spawn().unwrap(); }";
    let sees_only_production = |what: &str, before: &str| {
        let found = starts(&format!("{before}\n{production}"));
        assert_eq!(found.programs, vec![None], "{what}: the production start after it is seen, and nothing of the test-only thing: {found:?}");
        assert_eq!(found.idents.iter().map(String::as_str).collect::<Vec<_>>(), ["Command", "spawn"], "{what}: {found:?}");
    };
    // the report's case: a test-only field, then the next production function
    sees_only_production("a field", "struct S {\n    #[cfg(test)]\n    calls: Vec<String>,\n    b: u8,\n}");
    sees_only_production("the last field, no trailing comma", "struct S {\n    b: u8,\n    #[cfg(test)]\n    calls: Vec<String>\n}");
    sees_only_production("a field with commas in its generics", "struct S {\n    #[cfg(test)]\n    seen: HashMap<String, Vec<(u8, u8)>>,\n    b: u8,\n}");
    sees_only_production("a field of a function type", "struct S {\n    #[cfg(test)]\n    on: Box<dyn Fn(u8) -> Option<(u8, u8)>>,\n    b: u8,\n}");
    sees_only_production("a field that holds a Command of its own", "struct S {\n    #[cfg(test)]\n    child: Option<Command>,\n    b: u8,\n}");
    sees_only_production("a tuple field", "struct S(#[cfg(test)] Vec<String>, u8);");
    sees_only_production("an enum variant", "enum E {\n    A,\n    #[cfg(test)]\n    B { n: u8 },\n    #[cfg(test)]\n    C(u8),\n    D,\n}");
    sees_only_production("a match arm with an expression body", "fn m(x: u8) -> u8 { match x { #[cfg(test)] 0 => 1, _ => 2 } }");
    sees_only_production("a match arm with a block body", "fn m(x: u8) { match x { #[cfg(test)] 0 => { Command::new(\"x\").spawn().unwrap(); } _ => {} } }");
    sees_only_production("a struct expression's field", "fn m() -> S { S { #[cfg(test)] calls: vec![Command::new(\"x\")], b: 1 } }");
    sees_only_production("a call argument", "fn g() { h(\n    #[cfg(test)]\n    Command::new(\"x\"),\n    2,\n); }");
    sees_only_production("a statement", "fn m() {\n    #[cfg(test)]\n    let c = Command::new(\"x\").spawn();\n    let n = 1;\n}");
    sees_only_production("a statement that is a block", "fn m() {\n    #[cfg(test)]\n    { Command::new(\"x\").spawn().unwrap(); }\n    let n = 1;\n}");
    sees_only_production("an if with an else", "fn m() {\n    #[cfg(test)]\n    if a { Command::new(\"x\").spawn().unwrap(); } else { b(); }\n    c();\n}");
    sees_only_production("a use", "#[cfg(test)]\nuse std::process::{Command as C, Stdio};\nuse std::process::Command;");
    sees_only_production("a const", "#[cfg(test)]\nconst C: &[(u8, u8)] = &[(1, 2), (3, 4)];\nconst D: u8 = 1;");
    sees_only_production("a function with generics and a where clause", "#[cfg(test)]\nfn helper<A, B>(a: A, b: B) -> Result<(A, B), String> where A: Clone, B: Clone { Command::new(\"x\").spawn().unwrap(); }");
    sees_only_production("a method of an impl", "struct S;\nimpl S {\n    #[cfg(test)]\n    fn t(&self) { Command::new(\"x\").spawn().unwrap(); }\n    fn u(&self) {}\n}");
    sees_only_production("an item behind further attributes", "#[cfg(test)]\n#[allow(dead_code)]\n#[derive(Debug)]\npub(crate) struct S { c: Command }");
    sees_only_production("a module", "#[cfg(test)]\nmod tests { fn t() { Command::new(\"x\").spawn().unwrap(); } }");
    sees_only_production("a module declared in its own file", "#[cfg(test)]\nmod tests;");
    // the thing that is NOT test-only stays, whatever follows it
    assert!(!starts("struct S {\n    #[cfg(any(test, feature = \"conformance\"))]\n    calls: Command,\n    b: u8,\n}").idents.is_empty(), "cfg(any(test, ..)) is kept");
    // and the stripping keeps what is not removed, in order
    let toks = without_tests(&lex("struct S { a: u8, #[cfg(test)] b: Vec<(u8, u8)>, c: u8 } fn f() {}"));
    assert_eq!(toks, lex("struct S { a: u8,  c: u8 } fn f() {}"));
}

/// The scans are held on text. Each snippet is a way a front module could start the located Python, or hide that it does, that a short token list passes: each must be flagged by (a) a token
/// or (b) the structural scan, and the quiet ones must not be.
#[test]
fn the_scans_flag_each_way_of_starting_the_located_python_and_not_a_test_module() {
    // (name, a snippet, whether the token scan flags it, whether the structural scan flags a spawn in a module that is no launch site)
    let shapes: &[(&str, &str, bool, bool)] = &[
        ("the layout search by its other spelling", "fn f(e: &Path) { let p = crate::handoff::locate_with(e, 0).unwrap(); std::process::Command::new(p).spawn().unwrap(); }", true, true),
        ("the checkout's root joined to bin/iris", "fn f() { std::process::Command::new(crate::doctor::checkout().unwrap().join(\"bin\").join(\"iris\")).status().unwrap(); }", true, true),
        ("a literal bin/iris", "fn f() { let p = \"/srv/x/bin/iris\"; Command::new(p).output().unwrap(); }", false, true),
        ("the function form of CommandExt::exec", "fn f(c: &mut Command) { use std::os::unix::process::CommandExt; let _ = CommandExt::exec(c); }", true, true),
        ("the method form of exec", "fn f(mut c: Command) { let _ = c.exec(); }", true, true),
        ("a C exec", "fn f() { unsafe { libc::execv(p, a) }; }", true, true),
        ("a supervised start of the checkout's file", "fn f() { let s = iris_proc::supervise::Supervisor::global().unwrap(); s.spawn(Spec::tool(crate::doctor::checkout().unwrap(), l), |c| c).unwrap(); }", true, true),
        ("the platform crate's own spawn", "fn f(p: &OsStr) { iris_os::spawn::spawn(&Containment { program: p, args: &[] }, |_| {}).unwrap(); }", false, true),
        ("a fork", "fn f() { unsafe { libc::fork() }; }", false, true),
        ("Command under another name", "use std::process::Command as Run; fn f(p: &Path) { Run::new(p).spawn().unwrap(); }", false, true),
        ("a call after a // inside a string", "fn f(p: &Path) { let u = \"http://x\"; Command::new(p).spawn().unwrap(); }", false, true),
        ("a call after a test module", "#[cfg(test)]\nmod tests { fn t() {} }\nfn f(p: &Path) { Command::new(p).spawn().unwrap(); }", false, true),
        ("a call in a raw string's neighbour", "const S: &str = r#\"// \"#; fn f(p: &Path) { Command::new(p).spawn().unwrap(); }", false, true),
        ("the python's file as two components", "fn f(r: &Path) -> PathBuf { r.join(\"bin\").join(\"iris\") }", false, false),
    ];
    for (what, snippet, token, structural) in shapes {
        assert_eq!(!token_hits(snippet).is_empty(), *token, "{what}: the token scan");
        let found = starts(snippet);
        let flagged = !found.idents.is_empty() || !found.programs.is_empty();
        assert_eq!(flagged, *structural, "{what}: the structural scan, {found:?}");
        if *what == "the python's file as two components" {
            assert!(found.spells_the_python, "{what}: a path to the Python spelled by its components is seen");
        }
    }
    // a test module starts what it likes and a launcher is not found in it
    let quiet = "fn f() {}\n#[cfg(test)]\nmod tests {\n    use std::process::Command;\n    #[test]\n    fn t() { Command::new(\"python3\").arg(\"-c\").output().unwrap(); let _ = \"{\"; let c = '{'; let q = '\\''; let r = '}'; }\n}\nfn g() {}\n";
    assert_eq!(starts(quiet), Starts::default(), "a #[cfg(test)] module, with a brace in a string and a char, is not production code");
    // `cfg(any(test, ..))` is not test-only
    assert!(!starts("#[cfg(any(test, feature = \"conformance\"))]\nfn f() { Command::new(p).spawn(); }").idents.is_empty());
    // a path call of thread::spawn starts no process
    assert!(starts("fn f() { std::thread::spawn(|| {}); }").idents.is_empty());
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// 4. the run
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

const BAD: &[u8] = b"/srv/odd-\xff";

/// A private environment with no browser, inside the tree, whose `XDG_CONFIG_HOME` is `config` (or a good directory).
fn env_of(t: &Tree, config: Option<&[u8]>) -> Vec<(&'static str, OsString)> {
    let home = t.root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let mut env = with(base_env(t), "IRIS_IMPL_LOG", &t.log);
    let default_config = config.is_none();
    let config = config.map_or_else(|| home.join("c").into_os_string(), |b| OsString::from_vec(b.to_vec()));
    for (k, v) in [
        ("HOME", home.clone().into_os_string()),
        ("XDG_CONFIG_HOME", config),
        ("XDG_STATE_HOME", home.join("s").into_os_string()),
        ("XDG_CACHE_HOME", home.join("k").into_os_string()),
        ("XDG_DATA_HOME", home.join("d").into_os_string()),
        ("TMPDIR", t.root.join("tmp").into_os_string()),
        ("IRIS_SESSIONS", t.root.join("sessions.json").into_os_string()),
        ("IRIS_STATE", t.root.join("state").into_os_string()),
        ("IRIS_ARTIFACT_ROOT", t.root.join("art").into_os_string()),
        ("IRIS_CHROME", OsString::from("/nonexistent")),
    ] {
        env = with(env, k, v);
    }
    std::fs::create_dir_all(t.root.join("tmp")).unwrap();
    std::fs::create_dir_all(t.root.join("art")).unwrap();
    if default_config {
        // iris ships no profile: the two the rows below name are profile FILES in the private config directory, one local and one guarded remote (owner-only directory and files)
        let profiles = home.join("c/iris/profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o700)).unwrap();
        for (name, body) in [
            ("demo", r#"{"format": 1, "name": "demo", "port": 43020, "routes": ["/"]}"#),
            ("remote-demo", r#"{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/app/"], "scheme": "https", "host": "remote-demo.example.test", "remote": true}"#),
        ] {
            let at = profiles.join(format!("{name}.json"));
            std::fs::write(&at, body).unwrap();
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    env
}

/// One input of the row's inventory: what is run, and the words its answer must hold (on stdout or stderr), so a front that "never ran the Python" by answering nothing does not pass.
struct Row {
    name: &'static str,
    argv: Vec<OsString>,
    says: &'static str,
}

fn row(name: &'static str, argv: &[&str], says: &'static str) -> Row {
    Row { name, argv: os(argv), says }
}

#[test]
fn every_input_the_row_inventories_is_answered_by_rust_with_the_python_never_run() {
    let front = shipped_binary();
    let t = tree("no-python-rows", &front);
    let u = "http://127.0.0.1:9/";
    let mut rows = vec![
        // 1. the root, 2. every `-h` (all 37 parsers, below), 4. a usage error outside ASCII
        row("root: no verb", &[], "usage: iris"),
        row("root: an unknown verb", &["bogus"], "invalid choice: 'bogus'"),
        row("root: -h", &["-h"], "usage: iris"),
        row("a usage error outside ASCII", &["caf\u{e9}"], "invalid choice: 'caf\u{e9}'"),
        // 3. verify --device and --widths
        row("verify --device", &["verify", "demo", "/", "--device", "iphone-15", "--json"], "no-browser"),
        row("verify --widths", &["verify", "demo", "/", "--widths", "390,768", "--json"], "no-browser"),
        // 6. a pinned sandbox: refused by name where the box declares none, and never the Python
        row("prove a sandbox", &["prove", "--repo", "remote-demo@p5", "--json"], "sandbox"),
        row("sweep a sandbox", &["sweep", "remote-demo@p5", "--json"], "sandbox"),
        row("learn on the remote host", &["learn", "https://remote-demo.example.test:8443/", "--json"], ""),
        // 8. an empty target
        row("act --session ''", &["act", "--session", "", "--verb", "click", "--ref", "e1", "--json"], "no-such-session"),
        row("observe --url ''", &["observe", "--url", "", "--json"], "unknown repo None"),
        row("observe --repo ''", &["observe", "--repo", "", "--json"], "unknown repo ''"),
        row("measure --session '' --ref", &["measure", "--session", "", "--ref", "e1", "--json"], "unknown repo None"),
        row("look --session ''", &["look", "--session", "", "--json"], "unknown repo None"),
        row("baseline --url ''", &["baseline", "record", "x", "--url", "", "--json"], "unknown repo None"),
        row("session open --url ''", &["session", "open", "--url", "", "--json"], "unknown repo None"),
        // 9. prove with no target, or an empty one
        row("prove with no target", &["prove", "--json"], "chrome-headless-shell"),
        row("prove --url ''", &["prove", "--url", "", "--json"], "refused:scheme"),
        row("prove --repo ''", &["prove", "--repo", "", "--json"], "chrome-headless-shell"),
        // 10. look with no target, and `--repo` that resolves with no `--route` (the Python's traceback)
        row("look with no target", &["look", "--json"], "unknown repo None"),
        row("look --repo demo with no route", &["look", "--repo", "demo", "--json"], "pass --route"),
        // 11. integers past 64 bits
        row("observe --budget past 64 bits", &["observe", "--url", u, "--budget", "99999999999999999999", "--json"], "no-browser"),
        row("look --grid past 64 bits", &["look", "--url", u, "--grid", "99999999999999999999", "--json"], "no-browser"),
        row("look --at past 64 bits", &["look", "--url", u, "--at", "99999999999999999999,5", "--json"], "no-browser"),
        row("measure --nth past 64 bits", &["measure", "--url", u, "--role", "button", "--nth", "99999999999999999999", "--json"], "nth must be a whole number from 0 to 9999"),
        row("measure --dpr past 64 bits", &["measure", "--url", u, "--selector", "h1", "--dpr", "99999999999999999999", "--json"], "no-browser"),
        // 12. learn of a url `urlsplit` raises on, with a browser absent (the Python answers the browser check first) and with `--write` (its traceback)
        row("learn http://[::1", &["learn", "http://[::1", "--json"], "chrome-headless-shell"),
        row("learn http://[::1 --write --name", &["learn", "http://[::1", "--write", "--name", "appx", "--json"], "Invalid IPv6 URL"),
        // 17 and 18 and the cut's own refusals before a browser
        row("cut --audio-normalize with no take", &["cut", "nosuch.mp4", "--aspect", "1:1", "--out", "o.mp4", "--audio", "a.wav", "--audio-normalize", "--json"], "refused"),
        row("doctor --media", &["doctor", "--media", "--json"], "browser"),
    ];
    // 2. `-h` of every parser
    let helps: Vec<(String, Vec<OsString>)> = PARSERS
        .iter()
        .map(|p| (format!("{} -h", if p.path.is_empty() { "(root)" } else { p.path }), p.path.split(' ').filter(|w| !w.is_empty()).map(OsString::from).chain([OsString::from("-h")]).collect()))
        .collect();
    let env = env_of(&t, None);
    let mut failures: Vec<String> = Vec::new();
    let mut check = |name: &str, argv: &[OsString], says: &str, env: &[(&'static str, OsString)], cwd: &Path| {
        let _ = std::fs::remove_file(&t.log);
        let _ = std::fs::remove_file(&t.ran);
        let r = run(&t.front, cwd, argv, env, b"");
        let seen = format!("{}{}", r.out(), r.err());
        let stamp = stamps(&t);
        if sentinel_ran(&t) {
            failures.push(format!("{name}: the frozen Python RAN ({seen})"));
        } else if stamp.as_deref() != Some("rust\n") {
            failures.push(format!("{name}: stamp {stamp:?}, want one `rust` ({seen})"));
        } else if matches!(r.code, Some(126 | 127) | None) || seen.contains("cannot find the Python fallback") {
            failures.push(format!("{name}: exit {:?}, the front looked for a Python ({seen})", r.code));
        } else if !says.is_empty() && !seen.contains(says) {
            failures.push(format!("{name}: expected {says:?} in {seen:?}"));
        }
    };
    for r in &mut rows {
        check(r.name, &r.argv, r.says, &env, &t.cwd);
    }
    for (name, argv) in &helps {
        check(name, argv, "usage: iris", &env, &t.cwd);
    }
    // 5. an argument that is not UTF-8 reaching a verb's work, and the usage error that is not refused
    let odd = |v: &[u8]| OsString::from_vec(v.to_vec());
    check("a non-UTF-8 argument reaching a verb", &[OsString::from("shoot"), odd(b"http://x/\xff")], "refused:argument-not-utf8", &env, &t.cwd);
    check("a non-UTF-8 argument to `iris mcp`", &[OsString::from("mcp"), odd(b"\xff")], "unrecognized arguments", &env, &t.cwd);
    // 7. a configuration location that cannot be named: ten verbs, a named refusal each
    let bad_config = env_of(&t, Some(BAD));
    for (verb, argv) in [
        ("prove", &["prove", "--url", u][..]),
        ("sweep", &["sweep", "app"]),
        ("learn", &["learn", u]),
        ("baseline", &["baseline", "--url", u, "compare", "b"]),
        ("observe", &["observe", "--url", u]),
        ("measure", &["measure", "--url", u]),
        ("look", &["look", "--url", u]),
        ("session open", &["session", "open", "--url", u]),
        ("shoot", &["shoot", u]),
        ("down REPO", &["down", "app"]),
        ("record", &["record", "x.json"]),
    ] {
        check(&format!("{verb} under a config location that cannot be named"), &os(argv), "no configuration location", &bad_config, &t.cwd);
    }
    // 12 again, with a browser that exists (any executable: the preflight that parses the url comes BEFORE the browser is started, so none is launched): the frozen verb's traceback is `unreachable`
    // naming the parse in learn's own shape, and the Python is never asked
    let with_a_browser = with(env_of(&t, None), "IRIS_CHROME", "/bin/sh");
    check("learn http://[::1 with a browser present", &os(&["learn", "http://[::1", "--json"]), "Invalid IPv6 URL", &with_a_browser, &t.cwd);
    // 16. a temporary directory that is not UTF-8: `media remux` and `doctor --media`
    let mut bad_tmp = env_of(&t, None);
    bad_tmp = with(bad_tmp, "TMPDIR", OsString::from_vec(b"/tmp/odd-\xff".to_vec()));
    check("media remux under a TMPDIR that is not UTF-8", &os(&["media", "remux", "a.mp4", "o.mp4", "--json"]), "TMPDIR is not UTF-8", &bad_tmp, &t.cwd);
    check("doctor --media under a TMPDIR that is not UTF-8", &os(&["doctor", "--media", "--json"]), "TMPDIR is not UTF-8", &bad_tmp, &t.cwd);
    // 15. a working directory that is not UTF-8 for a relative take (an artifact root the door cannot name, and the same for `media remux`, are the cases of `cut_native.rs` and `media_native.rs`, which
    // have a take that reaches the out-path door)
    std::fs::write(t.cwd.join("take.mp4"), b"x").unwrap();
    let odd_cwd = t.root.join(OsString::from_vec(b"odd-cwd-\xff".to_vec()));
    std::fs::create_dir_all(&odd_cwd).unwrap();
    check("cut with a working directory that is not UTF-8", &os(&["cut", "take.mp4", "--aspect", "1:1", "--out", "o.mp4", "--json"]), "working directory that is not UTF-8", &env, &odd_cwd);
    assert!(failures.is_empty(), "{} of the inventory's inputs reached the Python or answered the wrong thing:\n{}", failures.len(), failures.join("\n"));

    // 13 and 14. no checkout above the binary: a flow NAME for `record`, and `cut --gif`. Since the cutover this is the SHIPPED binary's ordinary case, not a refusal: a name is read from the config
    // directory only (so `record` says it could not read the flow), and the encoder is the one compiled in (so `--gif` re-hashes it and goes on to the take, which is not there). The front is placed
    // where no `bin/iris` lies above it.
    let bare = scratch("no-python-bare");
    let bare_front = bare.join("front/iris");
    std::fs::create_dir_all(bare.join("front")).unwrap();
    std::fs::copy(&front, &bare_front).unwrap();
    support::executable(&bare_front);
    let bare_tree = Tree { root: bare.clone(), front: bare_front, sentinel: bare.join("bin/iris"), cwd: bare.clone(), log: bare.join("impl.log"), ran: bare.join("ran") };
    let bare_env = env_of(&bare_tree, None);
    for (name, argv, says) in [
        ("record a flow name with no checkout", os(&["record", "somename", "--json"]), "No such file or directory"),
        ("cut --gif with no install tree", os(&["cut", "take.mp4", "--aspect", "1:1", "--out", "o.gif", "--gif", "--json"]), "refused:take"),
    ] {
        let _ = std::fs::remove_file(&bare_tree.log);
        let r = run(&bare_tree.front, &bare, &argv, &bare_env, b"");
        let seen = format!("{}{}", r.out(), r.err());
        assert_eq!(stamps(&bare_tree).as_deref(), Some("rust\n"), "{name}: {seen}");
        assert!(seen.contains(says) && !seen.contains("cannot find the Python fallback"), "{name}: expected {says:?} in {seen}");
        assert_eq!(r.code, Some(1), "{name}: {seen}");
    }
    std::fs::remove_dir_all(&bare).unwrap();
}

/// Every tool of the server, called once with no arguments and once with a minimal set, through `iris mcp` of the shipped front: no call reaches the Python, and every stamp is `rust`.
#[test]
fn every_mcp_tool_is_answered_by_the_rust_server_with_the_python_never_run() {
    let t = tree("no-python-mcp", &shipped_binary());
    let env = env_of(&t, None);
    let minimal = |name: &str| -> &'static str {
        match name {
            "iris_ports" => r#"{"port": 1}"#,
            "iris_shoot" => r#"{"url": "http://127.0.0.1:9/"}"#,
            "iris_verify" => r#"{"repo": "demo", "route": "/", "device": "iphone-15"}"#,
            "iris_sweep" => r#"{"repo": "nosuchrepo"}"#,
            "iris_prove" => r"{}",
            "iris_serve" | "iris_down" => r#"{"repo": "nosuchrepo"}"#,
            "iris_open" => r#"{"url": ""}"#,
            "iris_upload" => r#"{"session": "s1", "ref": "e1", "paths": ["x"]}"#,
            "iris_tabs" | "iris_record_start" | "iris_record_stop" | "iris_snap" | "iris_close" => r#"{"session": "s1"}"#,
            "iris_observe" => r#"{"url": ""}"#,
            "iris_record" => r#"{"path": "nosuchflow"}"#,
            "iris_pause" => r#"{"session": "s1", "seconds": 0.1}"#,
            "iris_wait" => r#"{"session": "s1", "until": "text", "text": "x", "timeout": 1}"#,
            "iris_look" => r#"{"repo": "nosuchrepo"}"#,
            "iris_measure" => r#"{"url": "", "refs": ["e1"]}"#,
            "iris_act" => r#"{"session": "", "verb": "click", "ref": "e1"}"#,
            "iris_check" => r#"{"session": "s1", "check": "visible", "role": "button"}"#,
            "iris_flow" => r#"{"session": "s1", "action": "validate", "path": "nosuch.json"}"#,
            "iris_flow_validate" => r#"{"path": "nosuch.json"}"#,
            "iris_baseline" => r#"{"action": "record", "name": "x", "url": ""}"#,
            _ => r"{}",
        }
    };
    let names: Vec<String> = iris_mcp::table().tools.iter().map(|t| t.name.clone()).collect();
    assert!(names.len() >= 25, "{} tools", names.len());
    let mut command = Command::new(&t.front);
    command.arg("mcp").current_dir(&t.cwd).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    for (k, v) in &env {
        command.env(k, v);
    }
    let mut child = support::spawn(&mut command);
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut ask = |line: String| -> String {
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        rx.recv_timeout(Duration::from_secs(90)).unwrap_or_else(|_| panic!("the server did not answer: {line}"))
    };
    ask(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"no-python","version":"1"}}}"#.to_string());
    let mut id = 2;
    let mut calls = 0usize;
    let mut answered: Vec<String> = Vec::new();
    for name in &names {
        for arguments in ["{}", minimal(name)] {
            let reply = ask(format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"{name}\",\"arguments\":{arguments}}}}}"));
            id += 1;
            calls += 1;
            assert!(reply.contains(&format!("\"id\": {}", id - 1)) || reply.contains(&format!("\"id\":{}", id - 1)), "{name} {arguments}: {reply}");
            answered.push(format!("{name} {arguments}"));
        }
    }
    drop(stdin);
    let _ = child.wait();
    assert_eq!(calls, names.len() * 2);
    assert!(!sentinel_ran(&t), "a tool reached the frozen Python");
    let log = stamps(&t).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    assert!(!lines.is_empty(), "the server stamped nothing for {calls} calls");
    assert!(lines.iter().all(|l| *l == "rust"), "every stamp is rust: {lines:?}");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the MCP face of the tracebacks the front names (review F1)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// One `iris mcp` session of the shipped front: initialize, then each call in turn. The replies, one per call, as the server wrote them; the stamp log and the sentinel are the tree's.
fn mcp_session(t: &Tree, env: &[(&'static str, OsString)], calls: &[(&str, &str)]) -> Vec<String> {
    let mut command = Command::new(&t.front);
    command.arg("mcp").current_dir(&t.cwd).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    for (k, v) in env {
        command.env(k, v);
    }
    let mut child = support::spawn(&mut command);
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut ask = |line: String| -> String {
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        rx.recv_timeout(Duration::from_secs(90)).unwrap_or_else(|_| panic!("the server did not answer: {line}"))
    };
    ask(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"no-python","version":"1"}}}"#.to_string());
    let mut replies = Vec::new();
    for (i, (name, arguments)) in calls.iter().enumerate() {
        replies.push(ask(format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"tools/call\",\"params\":{{\"name\":\"{name}\",\"arguments\":{arguments}}}}}", i + 2)));
    }
    drop(stdin);
    let _ = child.wait();
    replies
}

/// The `result` of one reply: `(isError, the text of its first content block)`.
fn tool_result(reply: &str) -> (bool, String) {
    let doc = iris_script::pyjson::loads_text(reply.as_bytes()).unwrap_or_else(|_| panic!("not JSON: {reply}"));
    let result = doc.get("result").unwrap_or_else(|| panic!("no result in {reply}"));
    let is_error = result.get("isError") == Some(&iris_verdict::Value::Bool(true));
    let text = match result.get("content") {
        Some(iris_verdict::Value::List(blocks)) => blocks.first().and_then(|b| b.get("text")).and_then(iris_verdict::Value::as_str).unwrap_or("").to_string(),
        _ => String::new(),
    };
    (is_error, text)
}

/// Where the frozen server ends a call in a traceback, the Rust one answers what the frozen server's `_call` answers for it: a TOOL ERROR (`isError`), never a normal result. The frozen
/// `iris_look` of a repo that resolves, with no `route`, raises `AttributeError` out of `cmd_look` (`profiles.url_for(profile, None)`), and `_call` lists `AttributeError` among the exceptions a tool
/// is expected to raise, so its answer is `isError` and `iris_look failed: AttributeError: ...`. A client that branches on `isError` must see the same branch here (P8-48c review F1).
#[test]
fn over_mcp_a_look_of_a_repo_that_resolves_with_no_route_is_a_tool_error_and_never_a_result() {
    let t = tree("no-python-mcp-look", &shipped_binary());
    let env = env_of(&t, None);
    let replies = mcp_session(
        &t,
        &env,
        &[
            // the traceback of the frozen server: a profile that resolves, and no route
            ("iris_look", r#"{"repo": "demo"}"#),
            // an unknown repo is `unknown-repo` in both servers (a result, not an error), and a repo WITH a route is not this
            ("iris_look", r#"{"repo": "nosuchrepo"}"#),
            ("iris_look", r#"{"repo": "demo", "route": "/"}"#),
            // a url names its page, and an empty repo is "not given"
            ("iris_look", r#"{"url": "http://127.0.0.1:9/"}"#),
        ],
    );
    let (is_error, text) = tool_result(&replies[0]);
    assert!(is_error, "the frozen server answers a tool error here, so the Rust one must too: {}", replies[0]);
    assert!(text.starts_with("iris_look failed: "), "the frozen words are `<tool> failed: <detail>`: {text}");
    assert!(text.contains("unverified:no-target") && text.contains("pass route"), "a true sentence naming the missing route: {text}");
    assert!(!text.contains("AttributeError") && !text.contains("NoneType"), "the Python's accident is not the answer: {text}");
    let (is_error, text) = tool_result(&replies[1]);
    assert!(!is_error && text.contains("unknown-repo"), "an unknown repo is a result: {text}");
    let (is_error, text) = tool_result(&replies[2]);
    assert!(!is_error && !text.contains("no-target"), "a repo with a route is not the traceback: {text}");
    let (is_error, text) = tool_result(&replies[3]);
    assert!(!is_error && !text.contains("no-target"), "a url is a target: {text}");
    assert!(!sentinel_ran(&t), "a tool reached the frozen Python");
    let log = stamps(&t).unwrap_or_default();
    assert!(!log.is_empty() && log.lines().all(|l| l == "rust"), "every stamp is rust: {log:?}");
}

/// The other traceback stage 4 named, `learn` of a url `urlsplit` raises on, has no MCP face to differ on: neither server has an `iris_learn` tool (the frozen server never imports `cmd_learn`), so a
/// client's call is the same unknown-tool error on both, and no other tool's argv reaches the `learn` verb.
#[test]
fn learn_has_no_mcp_tool_on_either_server_so_its_traceback_has_no_mcp_face() {
    // (the frozen server's source did not name `learn` at the cutover, checked by reading `iris/mcp_server.py` then; the tree is retired, so the Rust table is the one thing left to read)
    let names: Vec<String> = iris_mcp::table().tools.iter().map(|t| t.name.clone()).collect();
    assert!(names.iter().all(|n| !n.contains("learn")), "{names:?}");
    let t = tree("no-python-mcp-learn", &shipped_binary());
    let env = env_of(&t, None);
    let replies = mcp_session(&t, &env, &[("iris_learn", r#"{"url": "http://[::1"}"#)]);
    let (is_error, text) = tool_result(&replies[0]);
    assert!(is_error && text.starts_with("unknown tool 'iris_learn'; known: "), "{text}");
    assert!(!sentinel_ran(&t));
}
