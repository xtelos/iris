//! The census of JSON decoders (P8-35, review fix): no decoder of text a PAGE built may be the strict one.
//!
//! A probe's answer is `JSON.stringify(...)` text, and the isolated-world readers cut a page's text at a UTF-16 unit (`alt.slice(0, 40)`, the clipping name at 200), so an emoji
//! across the cut leaves a LONE SURROGATE, which a well-formed `JSON.stringify` writes as the six characters `\ud83c`. The frozen Python's `json.loads` holds that in a `str`;
//! the strict reader refuses it, the reading reads as nothing, and the check it feeds never fires (a broken image the Python calls `fail:images` came back `pass`).
//! `iris_state::json::loads_probe` is the one reader of a probe's text. This test reads every source file of every crate and fails when a call to any other `loads` is
//! not one of the listed readers of FILES, so a new probe decoder that reaches for the strict one cannot be added without this list changing, and a reader of a file that
//! stops being one cannot stay on it by accident.
//!
//! The listing is by file and by count: a second strict call in a file already listed is a new decoder too. The scan is over TOKENS (`lex`), not lines: a character literal
//! such as `'"'`, a raw string, a nested block comment or a lifetime cannot hide a call or invent one; an item under `#[cfg(test)]` (a test module, a test-only fn) is skipped
//! by its own braces, so code AFTER a test module is read; a name renamed with `as` (`loads as strict_read`) is refused wherever it is, because the call under the new name could
//! not be counted; and a name used as a value (`.map(json::loads)`) counts as a use.
//!
//! A third kind of text is a CALLER's (argv, an MCP argument) that the Python reads with `json.loads(str)`: `CALLER_TEXT` lists those files, which read it with `loads_probe` (the text is
//! already stand-in encoded, and the Python accepts a lone surrogate escape in it), and a strict `loads` there is refused like any other.
//!
//! Set `IRIS_DECODER_CENSUS_ROOT` to a directory holding `crates/` to read another tree (how the pre-fix tree is shown to fail).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// The STRICT readers that are not a probe's text, each with the reason its input is a file (or a test's own buffer) and never a page's. Path from `rust/crates`, then how many
/// calls. Every file here is one a RUST iris wrote or the repo holds, so a lone surrogate in it is not a record iris made.
const FILE_READERS: &[(&str, usize, &str)] = &[
    ("iris-state/src/registry.rs", 1, "the session and server registries: a record with a lone surrogate in it is not one iris wrote, and a file Rust cannot read is `corrupt`, which refuses to reap"),
    ("iris-ritual/src/graduation.rs", 1, "`graduation.json`, the ledger committed in the repo"),
    ("iris-cdp-gen/src/lib.rs", 2, "the pinned protocol files and `PIN.json`, which the code generator reads at build time"),
    ("iris-session/src/localprofiles.rs", 1, "the profile files in `~/.config/iris` (their own reader, `pyjson`, which refuses what the Python's loader refuses)"),
    ("iris-script/src/flow.rs", 2, "a flow document (its own reader, `pyjson`): `load`, and `carries_placeholder`, which reads the file a save would replace"),
    ("iris-script/src/sandboxes.rs", 1, "`sandboxes.json` (its own reader, `pyjson::loads_text`)"),
    ("iris-script/src/credentials.rs", 1, "`credentials.json` (P8-39, its own reader, `pyjson::loads_text`: the box's file, never a page's text)"),
    ("iris-mcp/src/wire.rs", 1, "P8-40: one JSON-RPC line a CLIENT wrote on the server's stdin, read with `pyjson::loads_text` after an invalid byte inside a string became the escape `\\udcXX`: a lone surrogate (an escape the client sent, or one made of an invalid byte) lands as the stand-in the `NOT_UTF8` door refuses, which is the Python's own `_answer_message` refusal; never a page's text"),
    ("iris-mcp/src/table.rs", 1, "P8-40: `data/tools.json`, the frozen server's `TOOLS` rendered by `conformance/tools/gen_mcp_tools.py` and checked equal to it (a committed file, built into the binary)"),
    ("iris/src/mcp/mod.rs", 1, "P8-40: the JSON a verb printed, read back the way the frozen server's `_capture_json` does (`json.loads(buf.getvalue())`): the stdout of an in-process verb or of the frozen Python child, which `json.dumps` wrote with a lone surrogate as the escape `\\ud83c`, and `pyjson::loads_text` reads that escape as a stand-in as `json.loads` does"),
    ("iris-media/src/cut/vendor.rs", 1, "P8-47: `iris/vendor/MANIFEST.json`, the committed file the frozen `cut` reads with `json.load(open(manifest, encoding=\"utf-8\"))` (`read_manifest`): the repo's own file, never a page's text"),
];

/// The readers of a file the FROZEN PYTHON WRITES, and so the readers that must read it as the Python does: `json.dumps` writes a lone surrogate (a `name` from an argv byte that
/// is not UTF-8, which Python reads as surrogate escapes) as the six characters `\udcff`, and `json.loads` reads it back. The strict reader refuses it, so a baseline the Python
/// recorded under such a name read as `unverified:no-baseline` and a re-record of it as `refused:out`. Each is read with `loads_standin` (the bytes are the file's, nothing has encoded
/// them yet, which is the frame reader's situation), exactly `n` times and never with the strict one.
const PYTHON_WRITTEN: &[(&str, usize, &str)] = &[
    ("iris-ritual/src/baseline.rs", 1, "a baseline's metadata sidecar: `json.dumps({\"name\": name, ...})` of a name the Python took from argv, so it can hold a lone surrogate escape (`load_baseline`)"),
    ("iris-state/src/outpath.rs", 1, "`paths._json_kind` of an artifact iris is about to overwrite: a baseline sidecar the Python wrote can hold a lone surrogate escape, and a file nobody can read as JSON is not an artifact"),
];

/// The readers of text a CALLER hands in that the frozen Python holds as a `str` and reads with `json.loads(str)`: argv or an MCP argument, already stand-in encoded by whoever read it (an argv
/// byte that is not UTF-8 is a surrogate escape in the Python, a lone surrogate the MCP decoder read is a stand-in pair here). `json.loads(str)` accepts a lone surrogate ESCAPE (`"\ud800"`)
/// in it and refuses what it refuses otherwise (a BOM, trailing data, a document too deep, an integer past the digit limit) and accepts `NaN` and the infinities, all of which
/// `loads_probe` reads the same way. The strict `loads` refuses the escape, so a batch the Python runs read as `refused:steps` (P8-37). Not `loads_standin` (it would double a real U+10FFFF the text
/// already carries doubled) and not `pyjson` (its input is a FILE's bytes: it encodes every real character, so a stand-in pair in argv would be read as two real characters). Path from
/// `rust/crates`, then exactly how many `loads_probe` calls it makes: a listed file that makes none is a stale entry.
const CALLER_TEXT: &[(&str, usize, &str)] = &[("iris-ritual/src/batch.rs", 1, "`batch::steps_plan`, `cli._steps_plan`'s `json.loads(args.steps)` (`act --steps`: argv, or the MCP `steps` argument)")];

/// The decoder of the CDP frame itself, the one other place `loads_standin` is the right one: the bytes are the browser's, and nothing has encoded them yet.
const FRAME_READER: (&str, usize) = ("iris-cdp/src/actor.rs", 1);

const NAMES: [&str; 4] = ["loads", "loads_text", "loads_standin", "loads_probe"];

fn crates_dir() -> PathBuf {
    match std::env::var_os("IRIS_DECODER_CENSUS_ROOT") {
        Some(root) => PathBuf::from(root).join("crates"),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join(".."),
    }
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(read) = fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = read.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target" || n == "tests") {
                continue;
            }
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Punct(char),
    /// A string, a raw string, a character or a number: never code.
    Lit,
}

/// The tokens of one Rust source file. Comments (line and nested block) go, a string, a raw string (`r#"..."#`), a byte string and a character literal (`'"'`, `'\''`, `b'x'`)
/// become one `Lit`, a lifetime is its own identifier-free punctuation, and what is left is identifiers and single punctuation characters.
fn lex(text: &str) -> Vec<Tok> {
    let c: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let at = |i: usize| c.get(i).copied();
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '/' && at(i + 1) == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && at(i + 1) == Some('*') {
            let mut depth = 1;
            i += 2;
            while i < c.len() && depth > 0 {
                if c[i] == '/' && at(i + 1) == Some('*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && at(i + 1) == Some('/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if ch == '"' {
            i = skip_string(&c, i + 1);
            out.push(Tok::Lit);
        } else if ch == '\'' {
            // a character literal (`'x'`, `'"'`, `'\n'`, `'\u{1F600}'`) or a lifetime / label (`'a`)
            if at(i + 1) == Some('\\') {
                i += 2;
                while i < c.len() && c[i] != '\'' {
                    i += 1;
                }
                i += 1;
                out.push(Tok::Lit);
            } else if at(i + 2) == Some('\'') {
                i += 3;
                out.push(Tok::Lit);
            } else {
                i += 1;
                while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                    i += 1;
                }
            }
        } else if ch.is_alphabetic() || ch == '_' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            let word: String = c[start..i].iter().collect();
            // a prefixed literal: `r"`, `r#"`, `b"`, `br#"`, `c"`, `cr"`, and the byte character `b'x'`
            let prefixed = matches!(word.as_str(), "r" | "b" | "br" | "c" | "cr");
            let mut hashes = 0;
            while prefixed && at(i + hashes) == Some('#') {
                hashes += 1;
            }
            if prefixed && at(i + hashes) == Some('"') {
                i = if word.contains('r') { skip_raw(&c, i + hashes + 1, hashes) } else { skip_string(&c, i + hashes + 1) };
                out.push(Tok::Lit);
            } else if word == "b" && at(i) == Some('\'') {
                i += 1;
                if at(i) == Some('\\') {
                    i += 1;
                }
                while i < c.len() && c[i] != '\'' {
                    i += 1;
                }
                i += 1;
                out.push(Tok::Lit);
            } else {
                out.push(Tok::Ident(word));
            }
        } else if ch.is_ascii_digit() {
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(Tok::Lit);
        } else {
            out.push(Tok::Punct(ch));
            i += 1;
        }
    }
    out
}

/// The index after the closing `"` of a string whose body starts at `i`.
fn skip_string(c: &[char], mut i: usize) -> usize {
    while i < c.len() {
        match c[i] {
            '\\' => i += 2,
            '"' => return i + 1,
            _ => i += 1,
        }
    }
    i
}

/// The index after the closing `"` and `hashes` hashes of a raw string whose body starts at `i`.
fn skip_raw(c: &[char], mut i: usize, hashes: usize) -> usize {
    while i < c.len() {
        if c[i] == '"' && (0..hashes).all(|k| c.get(i + 1 + k) == Some(&'#')) {
            return i + 1 + hashes;
        }
        i += 1;
    }
    i
}

/// The tokens of the item that follows an attribute, skipped: to its `;`, or to the close of its `{ ... }` block, whichever ends it first at bracket depth zero.
fn skip_item(toks: &[Tok], mut i: usize) -> usize {
    let mut depth = 0i32;
    while i < toks.len() {
        match &toks[i] {
            Tok::Punct('(' | '[') => depth += 1,
            Tok::Punct(')' | ']') => depth -= 1,
            Tok::Punct(';') if depth == 0 => return i + 1,
            Tok::Punct('{') if depth == 0 => {
                let mut braces = 1;
                i += 1;
                while i < toks.len() && braces > 0 {
                    match &toks[i] {
                        Tok::Punct('{') => braces += 1,
                        Tok::Punct('}') => braces -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                return i;
            }
            _ => {}
        }
        i += 1;
    }
    i
}

/// The code of a file as tokens: everything but the items under `#[cfg(test)]` (a module's unit tests read buffers the test built, and are not a decoder of anything). Code after
/// such an item is kept.
fn code_tokens(text: &str) -> Vec<Tok> {
    let toks = lex(text);
    let mut out = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        let is_cfg_test = matches!(
            toks.get(i..i + 7),
            Some([Tok::Punct('#'), Tok::Punct('['), Tok::Ident(a), Tok::Punct('('), Tok::Ident(b), Tok::Punct(')'), Tok::Punct(']')]) if a == "cfg" && b == "test"
        );
        if is_cfg_test {
            i = skip_item(&toks, i + 7);
        } else {
            out.push(toks[i].clone());
            i += 1;
        }
    }
    out
}

/// `(decoder name, count)` of the uses in one source file: an identifier that is exactly `loads`, `loads_text`, `loads_standin` or `loads_probe`, in code that is not a `use`
/// import and not a definition (`fn loads`). A call (`loads(`), a path call (`json::loads(`) and the name as a value (`.map(json::loads)`) are each a use; prose, a string and a
/// longer identifier are not.
fn calls(text: &str) -> BTreeMap<&'static str, usize> {
    let toks = code_tokens(text);
    let mut out: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut in_use = false;
    for (i, t) in toks.iter().enumerate() {
        match t {
            Tok::Ident(w) if w == "use" => in_use = true,
            Tok::Punct(';') => in_use = false,
            Tok::Ident(w) if !in_use => {
                let Some(name) = NAMES.iter().find(|n| **n == w) else { continue };
                let defined = i > 0 && toks[i - 1] == Tok::Ident("fn".to_string());
                if !defined {
                    *out.entry(name).or_insert(0) += 1;
                }
            }
            _ => {}
        }
    }
    out
}

/// The decoders of this file that are renamed (`loads as strict_read`, in a `use` or anywhere): a call under the new name could not be counted, so a rename is refused.
fn aliases(text: &str) -> Vec<&'static str> {
    let toks = code_tokens(text);
    let mut out = Vec::new();
    for w in toks.windows(2) {
        if let [Tok::Ident(a), Tok::Ident(b)] = w {
            if b == "as" {
                if let Some(name) = NAMES.iter().find(|n| **n == a) {
                    out.push(*name);
                }
            }
        }
    }
    out
}

/// What is wrong with the sources under `crates` (an empty list is a pass).
fn violations(crates: &Path) -> Vec<String> {
    let mut files = Vec::new();
    let Ok(read) = fs::read_dir(crates) else { return vec![format!("{} is not a crates directory", crates.display())] };
    let mut dirs: Vec<PathBuf> = read.filter_map(|e| e.ok().map(|e| e.path())).collect();
    dirs.sort();
    for d in dirs {
        sources(&d.join("src"), &mut files);
    }
    let mut bad = Vec::new();
    let mut seen_probe = 0;
    let mut seen_files: Vec<&str> = Vec::new();
    let mut seen_python_written: Vec<&str> = Vec::new();
    let mut seen_caller: Vec<&str> = Vec::new();
    for f in &files {
        let rel = f.strip_prefix(crates).unwrap_or(f).to_string_lossy().replace('\\', "/");
        let text = fs::read_to_string(f).unwrap_or_default();
        for name in aliases(&text) {
            bad.push(format!("{rel}: `{name}` is renamed with `as`: a call under the new name cannot be counted by this census, so no decoder may be renamed (call it by its own name)"));
        }
        let found = calls(&text);
        if found.is_empty() {
            continue;
        }
        let strict = found.get("loads").copied().unwrap_or(0) + found.get("loads_text").copied().unwrap_or(0);
        let standin = found.get("loads_standin").copied().unwrap_or(0);
        let probe = found.get("loads_probe").copied().unwrap_or(0);
        seen_probe += probe;
        if let Some((p, n, _)) = CALLER_TEXT.iter().find(|(p, _, _)| *p == rel) {
            seen_caller.push(p);
            if probe != *n {
                bad.push(format!("{rel}: {probe} use(s) of `loads_probe`, the census lists {n} (a reader of text a caller hands in, CALLER_TEXT: it reads a lone surrogate escape as the Python's `json.loads(str)` does)"));
            }
        }
        let python_written = PYTHON_WRITTEN.iter().find(|(p, _, _)| *p == rel).map(|(p, n, _)| (*p, *n));
        let allowed = FILE_READERS.iter().find(|(p, _, _)| *p == rel).map(|(p, n, _)| (*p, *n));
        match (allowed, python_written) {
            (Some((p, n)), _) => {
                seen_files.push(p);
                if strict != n {
                    bad.push(format!("{rel}: {strict} strict use(s) of `loads`, the census lists {n} (a reader of a FILE); a decoder of text a page built is `iris_state::json::loads_probe`"));
                }
            }
            (None, Some(_)) => {
                if strict > 0 {
                    bad.push(format!("{rel}: {strict} strict use(s) of `loads` in a reader of a file the frozen Python writes: it must read a lone surrogate escape as the Python does (`loads_standin`, PYTHON_WRITTEN)"));
                }
            }
            (None, None) if strict > 0 => bad.push(format!(
                "{rel}: {strict} use(s) of the strict `loads`: text that came from a page must be read with `iris_state::json::loads_probe`, because an emoji cut at a UTF-16 unit leaves a lone surrogate the strict reader refuses (a check that reads nothing never fires); a reader of a file is listed in FILE_READERS with its reason"
            )),
            (None, None) => {}
        }
        let allowed_standin = match python_written {
            Some((p, n)) => {
                seen_python_written.push(p);
                n
            }
            None if rel == FRAME_READER.0 => FRAME_READER.1,
            None => 0,
        };
        if standin != allowed_standin {
            bad.push(format!(
                "{rel}: {standin} use(s) of `loads_standin`, the census allows {allowed_standin} (only the CDP frame reader {} and the readers of a file the Python writes, PYTHON_WRITTEN): a probe's text is already stand-in encoded and `loads_probe` is the reader of it",
                FRAME_READER.0
            ));
        }
    }
    for (p, _, _) in FILE_READERS {
        if !seen_files.contains(p) {
            bad.push(format!("{p}: listed as a reader of a file, and it makes no such call (a stale entry: remove it)"));
        }
    }
    for (p, _, _) in PYTHON_WRITTEN {
        if !seen_python_written.contains(p) {
            bad.push(format!("{p}: listed as a reader of a file the Python writes, and it makes no `loads_standin` call (a stale entry: remove it)"));
        }
    }
    for (p, _, _) in CALLER_TEXT {
        if !seen_caller.contains(p) {
            bad.push(format!("{p}: listed as a reader of a caller's text, and it makes no `loads_probe` call (a stale entry: remove it)"));
        }
    }
    if seen_probe == 0 {
        bad.push("no call of `loads_probe` anywhere: the census read nothing, or every probe decoder was removed".to_string());
    }
    bad
}

#[test]
fn no_decoder_of_text_a_page_built_is_the_strict_one() {
    let bad = violations(&crates_dir());
    assert!(bad.is_empty(), "\n{}\n", bad.join("\n"));
}

#[test]
fn the_census_sees_a_strict_decoder_added_to_a_probe_reader() {
    // the mutant: a tree whose probe reader (`readings.rs`) decodes with the strict reader again, and one whose new module imports and calls a bare `loads`
    let dir = std::env::temp_dir().join(format!("iris-decoder-census-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let src = dir.join("crates").join("iris-ritual").join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("readings.rs"), "fn probe_json(s: &str) { iris_state::json::loads_probe(s.as_bytes()); }\n").unwrap();
    assert!(!violations(&dir.join("crates")).iter().any(|v| v.starts_with("iris-ritual/src/readings.rs")), "a probe reader on `loads_probe` is clean");
    fs::write(src.join("readings.rs"), "fn probe_json(s: &str) { iris_state::json::loads(s.as_bytes()); }\n").unwrap();
    let found = violations(&dir.join("crates"));
    assert!(found.iter().any(|v| v.starts_with("iris-ritual/src/readings.rs: 1 use(s) of the strict `loads`")), "{found:?}");
    fs::write(src.join("readings.rs"), "use iris_state::json::loads;\nfn probe_json(s: &str) { let _ = loads(s.as_bytes()); }\n").unwrap();
    let found = violations(&dir.join("crates"));
    assert!(found.iter().any(|v| v.starts_with("iris-ritual/src/readings.rs: 1 use(s) of the strict `loads`")), "a bare `loads(` is a call too: {found:?}");
    fs::write(src.join("readings.rs"), "fn probe_json(s: &str) { iris_state::json::loads_standin(s.as_bytes()); }\n").unwrap();
    let found = violations(&dir.join("crates"));
    assert!(found.iter().any(|v| v.contains("`loads_standin`")), "the frame decoder on a probe's text doubles a real U+10FFFF twice: {found:?}");
    fs::write(src.join("readings.rs"), "// iris_state::json::loads(s) is what the first port did\nfn f() { let note = \"loads(\"; }\n").unwrap();
    assert!(!violations(&dir.join("crates")).iter().any(|v| v.starts_with("iris-ritual/src/readings.rs")), "prose and a string are not calls");
    let _ = fs::remove_dir_all(&dir);
}

/// A scratch `crates/` tree holding one source file, judged by the census.
fn scratch(tag: &str, rel: &str, source: &str) -> Vec<String> {
    let dir = std::env::temp_dir().join(format!("iris-decoder-census-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let file = dir.join("crates").join(rel);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, source).unwrap();
    let found = violations(&dir.join("crates"));
    let _ = fs::remove_dir_all(&dir);
    found
}

fn names_the_file(found: &[String], rel: &str) -> bool {
    found.iter().any(|v| v.starts_with(rel))
}

#[test]
fn a_strict_call_beside_a_double_quote_character_literal_is_seen() {
    // `'"'` is a character, not the start of a string: a line scanner took it for one and read the rest of the line as a string, so the call after it was invisible
    let rel = "iris-browser/src/mutd.rs";
    let found = scratch("charlit", rel, "pub fn f(s: &str) -> bool {\n    let q = '\"';\n    q == 'x' && iris_state::json::loads(s.as_bytes()).is_ok()\n}\n");
    assert!(names_the_file(&found, rel), "{found:?}");
    let same_line = scratch("charlit-same", rel, "pub fn f(s: &str) -> bool { let q = '\"'; iris_state::json::loads(s.as_bytes()).is_ok() }\n");
    assert!(names_the_file(&same_line, rel), "the realistic form, a guard and the call on one line: {same_line:?}");
    let guard = scratch("charlit-guard", rel, "pub fn f(v: &str) { if v.starts_with('\"') { let _ = iris_state::json::loads(v.as_bytes()); } }\n");
    assert!(names_the_file(&guard, rel), "{guard:?}");
    for literal in ["'\\''", "'\\\\'", "'\\u{10FFFF}'", "b'\"'"] {
        let found = scratch("charlit-escapes", rel, &format!("pub fn f(s: &str) {{ let q = {literal}; let _ = iris_state::json::loads(s.as_bytes()); }}\n"));
        assert!(names_the_file(&found, rel), "after {literal}: {found:?}");
    }
}

#[test]
fn a_renamed_decoder_is_refused_wherever_it_is() {
    let rel = "iris/src/look_cli.rs";
    let found = scratch("alias", rel, "use iris_state::json::loads as strict_read;\nfn f(b: &[u8]) { let _ = strict_read(b); }\n");
    assert!(found.iter().any(|v| v.starts_with(rel) && v.contains("renamed with `as`")), "{found:?}");
    let braced = scratch("alias-braced", rel, "use iris_state::json::{loads_probe, loads_standin as lp};\nfn f(b: &[u8]) { let _ = lp(b); }\n");
    assert!(braced.iter().any(|v| v.starts_with(rel) && v.contains("`loads_standin` is renamed")), "{braced:?}");
    let listed = scratch("alias-listed", "iris-state/src/registry.rs", "use crate::json::loads as parse;\nfn f(b: &[u8]) { let _ = parse(b); let _ = crate::json::loads(b); }\n");
    assert!(listed.iter().any(|v| v.starts_with("iris-state/src/registry.rs") && v.contains("renamed with `as`")), "a listed file may not rename either: {listed:?}");
    // `as` on anything else is not a rename of a decoder
    let clean = scratch("alias-clean", rel, "use std::io::Read as _;\nfn f(n: u8) -> u32 { n as u32 }\n");
    assert!(!names_the_file(&clean, rel), "{clean:?}");
}

#[test]
fn code_after_a_test_module_is_read() {
    // the unit tests are skipped by their own braces, not by cutting the file where they start
    let rel = "iris-cdp/src/codec.rs";
    let after = scratch("after-tests", rel, "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() { let _ = iris_state::json::loads(b\"{}\"); }\n    mod inner { fn u() {} }\n}\npub fn late(b: &[u8]) { let _ = iris_state::json::loads(b); }\n");
    assert!(after.iter().any(|v| v.starts_with(rel) && v.contains("1 use(s) of the strict `loads`")), "only the call after the module counts, once: {after:?}");
    let only_tests = scratch("only-tests", rel, "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() { let _ = iris_state::json::loads(b\"{}\"); }\n}\n");
    assert!(!names_the_file(&only_tests, rel), "a call inside the test module is a test's own buffer: {only_tests:?}");
    let test_fn = scratch("test-fn", rel, "#[cfg(test)]\nfn t(a: [u8; 2]) { let _ = iris_state::json::loads(&a); }\npub fn late(b: &[u8]) { let _ = iris_state::json::loads(b); }\n");
    assert!(test_fn.iter().any(|v| v.starts_with(rel) && v.contains("1 use(s) of the strict `loads`")), "a test-only fn ends at its own brace: {test_fn:?}");
    let test_use = scratch("test-use", rel, "#[cfg(test)]\nuse std::fmt;\npub fn late(b: &[u8]) { let _ = iris_state::json::loads(b); }\n");
    assert!(test_use.iter().any(|v| v.starts_with(rel)), "a test-only import ends at its `;`: {test_use:?}");
}

#[test]
fn a_decoder_used_as_a_value_is_a_use() {
    let rel = "iris-ritual/src/readings.rs";
    let found = scratch("value", rel, "fn f(b: &[u8]) { let _ = Some(b).map(iris_state::json::loads); }\n");
    assert!(found.iter().any(|v| v.starts_with(rel) && v.contains("1 use(s) of the strict `loads`")), "{found:?}");
}

#[test]
fn prose_strings_lifetimes_and_longer_names_are_not_uses() {
    let rel = "iris-ritual/src/readings.rs";
    let src = concat!(
        "// loads(s) is what the first port did\n",
        "/// `loads(` in a doc comment\n",
        "/* loads( in a block /* nested loads( */ comment */\n",
        "fn f<'a>(s: &'a str) -> &'a str {\n",
        "    let a = \"loads(\"; let b = r#\"loads(\"quoted\")\"#; let c = b\"loads(\"; let d = '(';\n",
        "    let reloads = 1; let loads_more = reloads; let _ = (a, b, c, d, loads_more);\n",
        "    iris_state::json::loads_probe(s.as_bytes()).ok();\n",
        "    s\n",
        "}\n",
        "fn loads(_b: &[u8]) {}\n",
    );
    let found = scratch("prose", rel, src);
    assert!(!names_the_file(&found, rel), "{found:?}");
}

#[test]
fn a_reader_of_a_file_the_python_writes_reads_it_as_the_python_does() {
    // `baseline.rs` and `outpath.rs` read a sidecar the frozen Python wrote, and `json.dumps` writes a lone surrogate as an escape: they must use `loads_standin`, exactly once
    let strict = scratch("pw-strict", "iris-ritual/src/baseline.rs", "fn load(b: &[u8]) { let _ = iris_state::json::loads(b); }\n");
    assert!(strict.iter().any(|v| v.starts_with("iris-ritual/src/baseline.rs") && v.contains("frozen Python writes")), "{strict:?}");
    let right = scratch("pw-right", "iris-ritual/src/baseline.rs", "fn load(b: &[u8]) { let _ = iris_state::json::loads_standin(b); }\n");
    assert!(!names_the_file(&right, "iris-ritual/src/baseline.rs"), "{right:?}");
    let twice = scratch("pw-twice", "iris-state/src/outpath.rs", "fn a(b: &[u8]) { let _ = loads_standin(b); let _ = loads_standin(b); }\n");
    assert!(twice.iter().any(|v| v.starts_with("iris-state/src/outpath.rs") && v.contains("2 use(s) of `loads_standin`")), "{twice:?}");
    let elsewhere = scratch("pw-elsewhere", "iris-ritual/src/measure.rs", "fn a(b: &[u8]) { let _ = iris_state::json::loads_standin(b); }\n");
    assert!(elsewhere.iter().any(|v| v.starts_with("iris-ritual/src/measure.rs") && v.contains("`loads_standin`")), "{elsewhere:?}");
}

#[test]
fn the_census_reads_the_real_tree_and_knows_the_probe_readers() {
    // the census is not vacuous: it finds the decoders it is about, in the files that read a page's answers
    let crates = crates_dir();
    for rel in ["iris-ritual/src/readings.rs", "iris-ritual/src/clipping.rs", "iris-ritual/src/frame_reads.rs", "iris-ritual/src/frames.rs", "iris-ritual/src/canvas.rs", "iris-ritual/src/hover.rs", "iris-ritual/src/reach.rs", "iris-ritual/src/measure.rs"] {
        let text = fs::read_to_string(crates.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        let found = calls(&text);
        assert!(found.get("loads_probe").copied().unwrap_or(0) >= 1, "{rel} decodes a probe's answer and must call `loads_probe`: {found:?}");
        assert_eq!(found.get("loads").copied().unwrap_or(0), 0, "{rel}");
    }
}

#[test]
fn a_reader_of_a_callers_text_is_held_to_loads_probe() {
    // `batch::steps_plan` read the `--steps` text with the strict reader, which refuses a lone surrogate escape the Python's `json.loads(str)` accepts
    let rel = CALLER_TEXT[0].0;
    let strict = scratch("caller-strict", rel, "pub fn steps_plan(raw: &str) { let _ = iris_state::json::loads(raw.as_bytes()); }\n");
    assert!(strict.iter().any(|v| v.starts_with(rel) && v.contains("1 use(s) of the strict `loads`")), "{strict:?}");
    let clean = scratch("caller-probe", rel, "pub fn steps_plan(raw: &str) { let _ = iris_state::json::loads_probe(raw.as_bytes()); }\n");
    assert!(!names_the_file(&clean, rel), "{clean:?}");
    let twice = scratch("caller-twice", rel, "pub fn f(raw: &str) { let _ = iris_state::json::loads_probe(raw.as_bytes()); let _ = iris_state::json::loads_probe(raw.as_bytes()); }\n");
    assert!(twice.iter().any(|v| v.starts_with(rel) && v.contains("2 use(s) of `loads_probe`, the census lists 1")), "{twice:?}");
    let stale = scratch("caller-stale", rel, "pub fn steps_plan(raw: &str) { let _ = raw; }\n");
    assert!(stale.iter().any(|v| v.starts_with(rel) && v.contains("stale entry")), "{stale:?}");
}
