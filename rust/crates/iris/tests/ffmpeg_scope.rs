//! P8-48 stage 5: `ffmpeg` is never on a verdict path, and this scan is what keeps it so. The Rust counterpart of `tests/test_ffmpeg_scope.py` (P7-41) and the sibling of `vendor_scope.rs`.
//!
//! A recording is never evidence and nothing optional may create a second path to a verdict (SPEC I-9). `ffmpeg` is optional by construction, so the structural rule is five statements, each a
//! test below, over the SOURCE trees of the workspace (`crates/*/src`, what ships):
//!
//! 1. ONLY `iris-media/src/ffmpeg/` names `IRIS_FFMPEG` (the one override), and only it names the program: no other file holds the string `"ffmpeg"` (or a path ending in `/ffmpeg`) beside a process
//!    start (`Command::new`, `Spec::tool`, a spawn, an `execve`);
//! 2. ONLY `iris-media/src/ffmpeg/child.rs` starts a child there (it is the one file of the module with a process start in it), and `Spec::tool` (the direct-exec, capped constructor made for the tool) is
//!    named by nothing else outside `iris-proc`, which defines it;
//! 3. ONLY its named users import the module: `iris-media/src/lib.rs` (declares it), `iris-media/src/doctor_media.rs` (`doctor --media`, which reads only the detection), `iris-media/src/cut/front.rs`
//!    (`--audio-normalize`) and `iris/src/media_cli.rs` (`media remux`). The list is the allowlist, and a test shows each of them is live (the scan finds the name there);
//! 4. NOTHING under `iris-mcp/` or `iris/src/mcp/` names `ffmpeg` in code at all, and neither names the media crate (the MCP server has no `iris_cut`, no `iris_media`, no way to start the tool);
//! 5. NO verdict crate (`iris-verdict`, `iris-ritual`, `iris-session`, `iris-state`, `iris-script`, `iris-observe`) names the module, `IRIS_FFMPEG`, the media crate or the program. (`dependency_graph.rs`
//!    holds the manifest edge from `cargo metadata`; this holds the text.)
//!
//! IT IS A SCAN OF SOURCE TEXT, and says so. It strips comments and keeps string literals (a name in a doc comment is prose; a name in a string is code), so a name built at run time (`"IRIS_" + "FFMPEG"`,
//! `concat!`) passes it, as the Python test's own list of what an AST scan misses applies; the manifest edge and the Python test's runtime leg are the other layers. Each rule is shown to bite by a
//! PLANTED violation judged by the same scanner, and the comment stripper is shown to strip a name in prose and keep one in a string with `//` before it.

use std::path::{Path, PathBuf};

const HOME: &str = "iris-media/src/ffmpeg/";
const CHILD: &str = "iris-media/src/ffmpeg/child.rs";

/// The files that may import the module (rule 3), and why.
const USERS: &[(&str, &str)] = &[
    ("iris-media/src/lib.rs", "declares `pub mod ffmpeg`"),
    ("iris-media/src/doctor_media.rs", "`iris doctor --media`: reads the detection and its public form, never runs a use"),
    ("iris-media/src/cut/front.rs", "`iris cut --audio-normalize`: `loudnorm` on the supplied audio"),
    ("iris/src/media_cli.rs", "`iris media remux`"),
];

/// The crates that judge (`dependency_graph.rs`'s list).
const VERDICT: &[&str] = &["iris-verdict", "iris-ritual", "iris-session", "iris-state", "iris-script", "iris-observe"];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").canonicalize().expect("rust/crates")
}

fn rust_files(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&p, root, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push((p.strip_prefix(root).unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&p).unwrap_or_default()));
        }
    }
}

/// The SOURCE trees of the workspace (`crates/*/src`): what ships. A test names the tool to exercise it, and is not what the rules are about.
fn sources() -> Vec<(String, String)> {
    let root = crates_dir();
    let mut out = Vec::new();
    for e in std::fs::read_dir(&root).unwrap().flatten() {
        let src = e.path().join("src");
        if src.is_dir() {
            rust_files(&src, &root, &mut out);
        }
    }
    assert!(out.len() > 100, "the scan found only {} source files", out.len());
    out
}

/// `text` without its comments: line comments (`//`, `///`, `//!`) and block comments (nested) become nothing (a newline stays), and every string, raw string and character literal is copied
/// whole, so a `//` inside a string does not start a comment and a name inside one is still there.
fn code_of(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && next == Some('*') {
            let mut depth = 1;
            i += 2;
            while i < c.len() && depth > 0 {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    if c[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
        } else if (ch == 'r' || (ch == 'b' && next == Some('r'))) && !out.chars().last().is_some_and(|p| p.is_alphanumeric() || p == '_') && {
            let mut j = i + usize::from(ch == 'b') + 1;
            while c.get(j) == Some(&'#') {
                j += 1;
            }
            c.get(j) == Some(&'"')
        } {
            // a raw string: r"..", r#".."#, br#".."#
            let mut j = i + usize::from(ch == 'b') + 1;
            let mut hashes = 0;
            while c[j] == '#' {
                hashes += 1;
                j += 1;
            }
            j += 1; // the opening quote
            loop {
                if j >= c.len() {
                    break;
                }
                if c[j] == '"' && (0..hashes).all(|k| c.get(j + 1 + k) == Some(&'#')) {
                    j += 1 + hashes;
                    break;
                }
                j += 1;
            }
            out.extend(&c[i..j.min(c.len())]);
            i = j;
        } else if ch == '"' {
            let start = i;
            i += 1;
            while i < c.len() && c[i] != '"' {
                i += if c[i] == '\\' { 2 } else { 1 };
            }
            i = (i + 1).min(c.len());
            out.extend(&c[start..i]);
        } else if ch == '\'' {
            // a character literal ('x', '\n', '\u{..}') or a lifetime ('a): copy the literal whole, the lifetime's quote alone
            let literal_end = if next == Some('\\') {
                let mut j = i + 2;
                while j < c.len() && c[j] != '\'' {
                    j += 1;
                }
                Some(j)
            } else if c.get(i + 2) == Some(&'\'') {
                Some(i + 2)
            } else {
                None
            };
            match literal_end {
                Some(end) => {
                    let end = (end + 1).min(c.len());
                    out.extend(&c[i..end]);
                    i = end;
                }
                None => {
                    out.push(ch);
                    i += 1;
                }
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

/// Every string literal of `code` (as written between the quotes, escapes left alone): enough to tell `"ffmpeg"` from prose.
fn literals_of(code: &str) -> Vec<String> {
    let c: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '"' {
            let mut j = i + 1;
            while j < c.len() && c[j] != '"' {
                j += if c[j] == '\\' { 2 } else { 1 };
            }
            out.push(c[i + 1..j.min(c.len())].iter().collect());
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out
}

/// Does this code start a process? (`Command::new`, a supervised spawn, `Spec::tool`, an exec, and `Containment {`, which every call of `iris_os::spawn::spawn` has to build.)
fn starts_a_process(code: &str) -> bool {
    ["Command::new(", "Spec::tool(", "Spec::browser(", "Spec::dev_server(", "Containment {", ".spawn(", "execve", "posix_spawn", "execvp"].iter().any(|t| code.contains(t))
}

/// Does this code hold a string that names the program (`"ffmpeg"`, `"/usr/bin/ffmpeg"`)?
fn names_the_program(code: &str) -> bool {
    literals_of(code).iter().any(|l| {
        let l = l.trim().to_ascii_lowercase();
        l == "ffmpeg" || l.ends_with("/ffmpeg") || l == "ffmpeg.exe" || l.ends_with("/ffmpeg.exe")
    })
}

/// Does this code import or declare the module? (`crate::ffmpeg::..`, `iris_media::ffmpeg`, `mod ffmpeg`, `use ffmpeg`.)
fn names_the_module(code: &str) -> bool {
    code.contains("ffmpeg::") || code.contains("mod ffmpeg") || code.contains("use ffmpeg") || code.contains("::ffmpeg;") || code.contains("::ffmpeg}") || code.contains("::ffmpeg,")
}

fn in_home(path: &str) -> bool {
    path.starts_with(HOME)
}

/// Rule 1: files outside the module that name the override, or that name the program beside a process start.
fn names_the_override_or_starts_the_tool<'a>(files: &'a [(String, String)]) -> Vec<&'a str> {
    files
        .iter()
        .filter(|(p, _)| !in_home(p))
        .filter(|(_, t)| {
            let code = code_of(t);
            code.contains("IRIS_FFMPEG") || (names_the_program(&code) && starts_a_process(&code))
        })
        .map(|(p, _)| p.as_str())
        .collect()
}

/// Rule 2: files of the module other than `child.rs` that start a process, and files outside it and outside `iris-proc` that name `Spec::tool`.
fn starts_a_child_elsewhere<'a>(files: &'a [(String, String)]) -> Vec<&'a str> {
    files
        .iter()
        .filter(|(p, t)| {
            let code = code_of(t);
            (in_home(p) && p != CHILD && starts_a_process(&code)) || (!in_home(p) && !p.starts_with("iris-proc/") && code.contains("Spec::tool"))
        })
        .map(|(p, _)| p.as_str())
        .collect()
}

/// Rule 3: files outside the module and off the allowlist that name the module.
fn imports_the_module_unlisted<'a>(files: &'a [(String, String)]) -> Vec<&'a str> {
    files.iter().filter(|(p, t)| !in_home(p) && !USERS.iter().any(|(u, _)| u == p) && names_the_module(&code_of(t))).map(|(p, _)| p.as_str()).collect()
}

/// Rule 4: the MCP server's files that name `ffmpeg` (any case) or the media crate in code.
fn the_mcp_names_ffmpeg<'a>(files: &'a [(String, String)]) -> Vec<&'a str> {
    files
        .iter()
        .filter(|(p, _)| p.starts_with("iris-mcp/") || p.starts_with("iris/src/mcp/"))
        .filter(|(_, t)| {
            let code = code_of(t);
            code.to_ascii_lowercase().contains("ffmpeg") || code.contains("iris_media") || code.contains("iris-media")
        })
        .map(|(p, _)| p.as_str())
        .collect()
}

/// Rule 5: files of a verdict crate that name the module, the override, the media crate or the program.
fn a_verdict_crate_names_it<'a>(files: &'a [(String, String)]) -> Vec<&'a str> {
    files
        .iter()
        .filter(|(p, _)| VERDICT.iter().any(|v| p.starts_with(&format!("{v}/"))))
        .filter(|(_, t)| {
            let code = code_of(t);
            names_the_module(&code) || code.contains("IRIS_FFMPEG") || code.contains("iris_media") || names_the_program(&code)
        })
        .map(|(p, _)| p.as_str())
        .collect()
}

#[test]
fn only_the_module_names_the_override_and_the_program_beside_a_process_start() {
    let files = sources();
    assert_eq!(names_the_override_or_starts_the_tool(&files), Vec::<&str>::new(), "a file outside `iris-media/src/ffmpeg/` names `IRIS_FFMPEG`, or names the program beside a process start");
    // the scan is not vacuous: the home names the override and holds the one process start
    assert!(files.iter().any(|(p, t)| p == "iris-media/src/ffmpeg/mod.rs" && code_of(t).contains("\"IRIS_FFMPEG\"")), "the module no longer declares the override as a string: the scan would pass over a rename");
    assert!(files.iter().any(|(p, t)| p == CHILD && code_of(t).contains("Spec::tool(")));
}

#[test]
fn only_the_child_file_starts_a_process_and_only_the_module_names_the_direct_exec_constructor() {
    let files = sources();
    assert_eq!(starts_a_child_elsewhere(&files), Vec::<&str>::new(), "a file of the module other than `child.rs` starts a process, or a file outside it and `iris-proc` names `Spec::tool`");
    assert!(files.iter().any(|(p, t)| p == "iris-proc/src/supervise.rs" && code_of(t).contains("pub fn tool(")), "`iris-proc` still defines the constructor (the scan is live)");
}

#[test]
fn only_its_named_users_import_the_module_and_each_of_them_does() {
    let files = sources();
    assert_eq!(imports_the_module_unlisted(&files), Vec::<&str>::new(), "a file off the allowlist names the ffmpeg module");
    for (user, why) in USERS {
        assert!(files.iter().any(|(p, t)| p == user && names_the_module(&code_of(t))), "{user} ({why}) no longer names the module: the allowlist is stale, or the scan is blind to it");
    }
    // `doctor --media` reads the detection and never runs a use; `iris cut` reaches the adapter through `front` alone (no `ffmpeg` name in the front crate's cut entry)
    let doctor = files.iter().find(|(p, _)| p == "iris-media/src/doctor_media.rs").map(|(_, t)| code_of(t)).unwrap();
    assert!(!doctor.contains("pipeline"), "doctor_media.rs reaches the pipeline (a use): it may read the detection only");
    let cut_cli = files.iter().find(|(p, _)| p == "iris/src/cut_cli.rs").map(|(_, t)| code_of(t)).unwrap();
    assert!(!cut_cli.to_ascii_lowercase().contains("ffmpeg"), "cut_cli.rs names ffmpeg: the cut's front reaches the adapter through `front::judge_here`");
}

#[test]
fn nothing_under_the_mcp_server_names_ffmpeg_or_the_media_crate() {
    let files = sources();
    assert_eq!(the_mcp_names_ffmpeg(&files), Vec::<&str>::new(), "the MCP server names ffmpeg or the media crate: nothing there may start the tool");
    assert!(files.iter().filter(|(p, _)| p.starts_with("iris/src/mcp/")).count() >= 5 && files.iter().filter(|(p, _)| p.starts_with("iris-mcp/")).count() >= 3, "the MCP trees are real: the scan looked at them");
}

#[test]
fn no_verdict_crate_names_the_module_the_override_the_media_crate_or_the_program() {
    let files = sources();
    assert_eq!(a_verdict_crate_names_it(&files), Vec::<&str>::new(), "a verdict crate can name ffmpeg: a film could then move a verdict");
    for v in VERDICT.iter().filter(|v| **v != "iris-observe") {
        assert!(files.iter().filter(|(p, _)| p.starts_with(&format!("{v}/"))).count() >= 2, "{v}: the scan found no source of it");
    }
}

#[test]
fn the_comment_stripper_drops_prose_and_keeps_code() {
    // a name in a doc comment, a line comment and a block comment is prose
    for prose in ["//! IRIS_FFMPEG names the binary", "/// IRIS_FFMPEG", "let x = 1; // IRIS_FFMPEG", "/* IRIS_FFMPEG */ let x = 1;", "/* a /* nested IRIS_FFMPEG */ still IRIS_FFMPEG */ let x = 1;"] {
        assert!(!code_of(prose).contains("IRIS_FFMPEG"), "{prose:?} was kept: {:?}", code_of(prose));
    }
    // a name in a string is code, whatever is written before it (a `//` inside a string does not start a comment)
    for code in [r#"let n = "IRIS_FFMPEG";"#, r#"let u = "http://x"; let n = "IRIS_FFMPEG";"#, r##"let n = r#"IRIS_FFMPEG "quoted" //"#;"##, r#"let n = "a \" // IRIS_FFMPEG";"#, r#"let c = '"'; let n = "IRIS_FFMPEG";"#, "fn f<'a>(x: &'a str) { let n = \"IRIS_FFMPEG\"; }"] {
        assert!(code_of(code).contains("IRIS_FFMPEG"), "{code:?} was stripped: {:?}", code_of(code));
    }
    // and a comment after code does not hide code that follows on the next line
    assert!(code_of("let a = 1; // x\nlet n = \"IRIS_FFMPEG\";").contains("IRIS_FFMPEG"));
}

#[test]
fn each_rule_bites_on_a_planted_violation_and_passes_the_clean_tree() {
    let at = |path: &str, body: &str| -> Vec<(String, String)> { vec![(path.to_string(), body.to_string())] };
    // RULE 1: the override, and the program beside a process start, outside the module
    for (path, body) in [
        ("iris-media/src/cut/front.rs", r#"let v = std::env::var("IRIS_FFMPEG");"#),
        ("iris-media/src/doctor_media.rs", r#"let n = "IRIS_FFMPEG";"#),
        ("iris/src/doctor.rs", r#"std::process::Command::new("ffmpeg").arg("-version");"#),
        ("iris-browser/src/probe.rs", r#"let p = "/usr/local/bin/ffmpeg"; let c = Command::new(p);"#),
        ("iris-cdp/src/x.rs", r#"let program = "ffmpeg"; child.spawn().unwrap();"#),
        ("iris-ritual/src/x.rs", r#"let w = Containment { program: "ffmpeg".as_ref(), args }; iris_os::spawn::spawn(&w, f);"#),
    ] {
        assert_eq!(names_the_override_or_starts_the_tool(&at(path, body)), vec![path], "rule 1 went over: {body}");
    }
    // the same names INSIDE the module, and prose outside it, are not a violation
    assert!(names_the_override_or_starts_the_tool(&at("iris-media/src/ffmpeg/detect.rs", r#"let n = "IRIS_FFMPEG"; Command::new("ffmpeg");"#)).is_empty());
    assert!(names_the_override_or_starts_the_tool(&at("iris/src/x.rs", "// IRIS_FFMPEG, and Command::new(\"ffmpeg\") in prose\nlet a = 1;")).is_empty());
    // `"ffmpeg"` as a report key with no process start (`doctor_media.rs`, `media_cli.rs` today) is not a start
    assert!(names_the_override_or_starts_the_tool(&at("iris-media/src/doctor_media.rs", r#"let k = "ffmpeg".to_string();"#)).is_empty());
    // RULE 2: a second file of the module that starts a process; the constructor named outside the module and `iris-proc`
    for (path, body) in [
        ("iris-media/src/ffmpeg/detect.rs", "let c = Command::new(p);"),
        ("iris-media/src/ffmpeg/pipeline.rs", "sup.spawn(spec, f);"),
        ("iris-media/src/ffmpeg/detect.rs", "iris_os::spawn::spawn(&Containment { program, args }, f);"),
        ("iris-media/src/cut/front.rs", "let s = Spec::tool(p, l);"),
        ("iris-browser/src/probe.rs", "iris_proc::supervise::Spec::tool(p, l)"),
    ] {
        assert_eq!(starts_a_child_elsewhere(&at(path, body)), vec![path], "rule 2 went over: {body}");
    }
    assert!(starts_a_child_elsewhere(&at(CHILD, "let s = Spec::tool(p, l); Supervisor::global().spawn(s, f);")).is_empty());
    assert!(starts_a_child_elsewhere(&at("iris-proc/src/supervise.rs", "pub fn tool() {} // Spec::tool(")).is_empty());
    // RULE 3: an import off the allowlist, in each spelling
    for (path, body) in [
        ("iris/src/doctor.rs", "use iris_media::ffmpeg::detect;"),
        ("iris/src/mcp/tools.rs", "use iris_media::ffmpeg;"),
        ("iris-ritual/src/x.rs", "crate::ffmpeg::pipeline::remux(a)"),
        ("iris-media/src/cut/chrome.rs", "use crate::ffmpeg::Use;"),
        ("iris-media/src/audio_in.rs", "pub mod ffmpeg;"),
        ("iris/src/cut_cli.rs", "use iris_media::ffmpeg::Bounds;"),
    ] {
        assert_eq!(imports_the_module_unlisted(&at(path, body)), vec![path], "rule 3 went over: {body}");
    }
    for (path, _) in USERS {
        assert!(imports_the_module_unlisted(&at(path, "use crate::ffmpeg::pipeline;")).is_empty(), "{path} is on the allowlist");
    }
    assert!(imports_the_module_unlisted(&at("iris/src/x.rs", "// use iris_media::ffmpeg::pipeline;")).is_empty());
    // RULE 4: the MCP server, in any case
    for (path, body) in [
        ("iris/src/mcp/tools.rs", r#"let p = "ffmpeg";"#),
        ("iris-mcp/src/server.rs", "use iris_media::cut;"),
        ("iris/src/mcp/mod.rs", "fn run_FFmpeg() {}"),
        ("iris-mcp/src/x.rs", "let a = Ffmpeg::new();"),
    ] {
        assert_eq!(the_mcp_names_ffmpeg(&at(path, body)), vec![path], "rule 4 went over: {body}");
    }
    assert!(the_mcp_names_ffmpeg(&at("iris/src/mcp/tools.rs", "// no ffmpeg here, on purpose\nfn f() {}")).is_empty());
    // RULE 5: each verdict crate, each spelling
    for v in VERDICT {
        for body in ["use iris_media::ffmpeg::detect;", "crate::ffmpeg::Use::Remux", r#"let n = "IRIS_FFMPEG";"#, r#"let p = "ffmpeg";"#, "use iris_media::cut::run;"] {
            let path = format!("{v}/src/x.rs");
            assert_eq!(a_verdict_crate_names_it(&at(&path, body)), vec![path.as_str()], "rule 5 went over for {v}: {body}");
        }
    }
    // the states registry names the states by their words ("unverified:ffmpeg-failed"), which is not a name of the module or the program
    assert!(a_verdict_crate_names_it(&at("iris-verdict/src/states.rs", r#"pub const A: &str = "unverified:ffmpeg-failed"; pub const B: &str = "refused:ffmpeg-absent";"#)).is_empty());
    assert!(a_verdict_crate_names_it(&at("iris-state/src/writability.rs", "//! ffmpeg's cap, in prose")).is_empty());
}
