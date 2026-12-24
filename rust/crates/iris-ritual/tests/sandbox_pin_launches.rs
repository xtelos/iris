//! D-14, security audit F1 of P8-39: **no browser is launched in this workspace without taking the sandbox pin, and a future launch cannot forget it quietly.**
//!
//! The audit found five verbs native for a sandbox name that launched a browser WITHOUT the private certificate store and the leaf check, because each launch site assembled its own
//! `Browser::open_pipe(..)` and only the verify one remembered the pin. The fix is one step, [`iris_ritual::sandbox_pin::arm`], that every launch calls between making its profile
//! directory and spawning the browser, fed by `Plan::pin` (the value that also carries the resolver rule), and this guard reads the sources and fails when:
//!
//! * a file that spawns a browser (`open_pipe`, `open_pipe_env` or `Browser::launch`) is not on the list below, so a new door is looked at by a person before it ships;
//! * a listed file spawns with `open_pipe(` (which passes no environment, so no private `HOME`) where it should say `open_pipe_env(`;
//! * a listed file has fewer calls to `sandbox_pin::arm(` than spawns, or a call of it whose second argument is not the plan's pin (`plan.pin...`: `None`, a stray value or a made-up one does not count).
//!
//! It also fails when a file outside `iris-cdp`'s two names `iris_os::pipe`, the only way to make the pipe a browser is driven on: a launch built on it would pass the
//! list above by.
//!
//! A TEXT guard has the usual limits (it cannot see a spawn built through a wrapper), which is why the list is closed and short and each entry says why it is there. The behaviour is
//! proved against a real browser by `crates/iris/tests/sandbox_pin_doors.rs` (every door, both a stand-in certificate and the true one).

use std::path::{Path, PathBuf};

/// Every file under `rust/crates/*/src` that spawns a browser, and what that one owes the pin. `arms` is how many `sandbox_pin::arm(` calls it must make.
const SPAWNERS: &[(&str, Spawn)] = &[
    // the definition of the spawn itself (`Browser::launch` calls `open_pipe_env` with the options' own environment): not a door
    ("iris-cdp/src/browser.rs", Spawn::Definition),
    // verify and shoot, and `open_for_session` (baseline): one arm each
    ("iris-ritual/src/oneshot.rs", Spawn::Arms(2)),
    // `Host::open`: observe, look, measure and `session open`
    ("iris-ritual/src/sessions.rs", Spawn::Arms(1)),
    // the proof browser spawns in `proof.rs` and its page reading REFUSES a sandbox origin (`verify::verify_inner`, `not_looked`: it applies neither the resolver rule nor the pin), so it never reaches one
    ("iris-ritual/src/proof.rs", Spawn::RefusesSandbox),
    // the one launch of `iris prove` (P8-41), `iris sweep` (P8-42), `iris learn` (P8-43) and `iris record` (P8-44). Since P8-48c stage 3 (D-21a) ALL FOUR take the pin here: a run whose plan names a
    // sandbox gets the private certificate store and the leaf check from `start_browser`, and the three that used to refuse a pinned plan (and hand a sandbox to the frozen Python from argv) run it
    ("iris-ritual/src/oneshot/proving.rs", Spawn::Arms(1)),
    // the media crate's scratch browser (`iris cut`, `iris doctor --media`): it loads a page of its own over a blackhole of EVERY host name (D-19, D-20), so it can never reach a sandbox's origin
    // (P8-48 added it to the workspace; this guard was red on it until P8-48c stage 3 listed it)
    ("iris-media/src/cut/chrome.rs", Spawn::Scratch),
];

enum Spawn {
    Definition,
    Arms(usize),
    /// A browser that loads a scratch page of its own with every host name blackholed (`--host-resolver-rules=MAP * ~NOTFOUND`): it has no origin of a sandbox to take.
    Scratch,
    RefusesSandbox,
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The code lines of a file (a `//` line and a doc line are prose, not a call).
fn code_lines(text: &str) -> Vec<&str> {
    text.lines().filter(|l| !l.trim_start().starts_with("//")).collect()
}

/// The second argument of the `sandbox_pin::arm(` call on this line (`arm(profile_dir, PIN, &mut opts)`), cut at the comma that ends it, brackets respected.
fn pin_argument(call: &str) -> Option<&str> {
    let args = &call[call.find("sandbox_pin::arm(")? + "sandbox_pin::arm(".len()..];
    let (mut depth, mut commas, mut start) = (0i32, 0, 0);
    for (i, c) in args.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return None,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                commas += 1;
                if commas == 1 {
                    start = i + 1;
                } else {
                    return Some(args[start..i].trim());
                }
            }
            _ => {}
        }
    }
    None
}

fn spawns(lines: &[&str], what: &str) -> usize {
    lines.iter().filter(|l| l.contains(what)).count()
}

#[test]
fn the_pin_argument_is_read_from_a_call_and_only_the_plans_pin_passes() {
    let read = |l: &str| pin_argument(l).map(str::to_string);
    for ok in [
        "    let check = crate::sandbox_pin::arm(profile.path(), plan.pin.as_ref(), &mut opts).map_err(|why| fail(\"a\", format!(\"b {why}\")))?;",
        "    let check: Option<Check> = match crate::sandbox_pin::arm(profile.path(), plan.pin.as_ref().or(pin), &mut opts) {",
    ] {
        assert!(read(ok).is_some_and(|p| p.starts_with("plan.pin")), "{ok}: {:?}", read(ok));
    }
    // the mutants the review measured: no pin, a pin that is not the plan's, a call that does not close
    assert_eq!(read("let c = crate::sandbox_pin::arm(profile.path(), None, &mut opts)").as_deref(), Some("None"));
    assert_eq!(read("let c = sandbox_pin::arm(p, some_other_pin, &mut o)").as_deref(), Some("some_other_pin"));
    assert_eq!(read("let c = sandbox_pin::arm(p)"), None);
    assert_eq!(read("let c = sandbox_pin::arm(p,"), None);
}

#[test]
fn every_file_that_spawns_a_browser_is_listed_and_every_listed_launch_takes_the_pin() {
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates_dir()).unwrap().flatten() {
        sources(&krate.path().join("src"), &mut files);
    }
    assert!(files.len() > 100, "the walk found the workspace's sources ({} files)", files.len());
    let mut seen = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(crates_dir()).unwrap().to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(file).unwrap();
        let lines = code_lines(&text);
        let (plain, with_env, launch) = (spawns(&lines, "open_pipe("), spawns(&lines, "open_pipe_env("), spawns(&lines, "Browser::launch("));
        if plain + with_env + launch == 0 {
            continue;
        }
        let Some((_, rule)) = SPAWNERS.iter().find(|(name, _)| *name == rel) else {
            panic!("{rel} spawns a browser (open_pipe x{plain}, open_pipe_env x{with_env}, Browser::launch x{launch}) and is not on the list of launches that take the sandbox pin: call `sandbox_pin::arm` before it, feed it `Plan::pin`, and list the file here");
        };
        seen.push(rel.clone());
        match rule {
            Spawn::Definition => {}
            Spawn::Scratch => {
                assert!(text.contains("--host-resolver-rules={BLACKHOLE_RULE}") && text.contains("MAP * ~NOTFOUND"), "{rel}: the scratch browser no longer launches with the blackhole of every host name, so it is no longer a browser that cannot reach a sandbox");
            }
            Spawn::Arms(n) => {
                assert_eq!(plain, 0, "{rel}: a launch that passes no environment gives the browser no private HOME (use open_pipe_env with the options' env)");
                assert_eq!(with_env, *n, "{rel}: the number of spawns changed: each needs its own `sandbox_pin::arm` and an entry here");
                let arms: Vec<&&str> = lines.iter().filter(|l| l.contains("sandbox_pin::arm(")).collect();
                assert_eq!(arms.len(), *n, "{rel}: one `sandbox_pin::arm(` per spawn: {arms:?}");
                for call in arms {
                    // THE PIN ARGUMENT, parsed (P8-39 review, finding 3: `call.contains("pin")` was true of every line it looked at, since each holds `sandbox_pin`, and passed
                    // `arm(.., None, ..)`): the second argument of the call must be the plan's pin
                    let pin = pin_argument(call).unwrap_or_else(|| panic!("{rel}: the arm call's pin argument could not be read (keep the call on one line): {call}"));
                    assert!(pin.starts_with("plan.pin"), "{rel}: the arm call does not pass the plan's pin (`plan.pin...`), it passes `{pin}`: {call}");
                }
            }
            Spawn::RefusesSandbox => {
                let verify = std::fs::read_to_string(crates_dir().join("iris-ritual/src/verify.rs")).unwrap();
                assert!(verify.contains("a proof browser applies neither the sandbox's resolver rule nor its key pin"), "{rel}: the proof browser's page reading no longer refuses a sandbox origin");
            }
        }
    }
    for (name, _) in SPAWNERS {
        assert!(seen.iter().any(|s| s == name), "{name} is listed as a launch and no longer spawns a browser: update the list");
    }
}

/// The files that may name `iris_os::pipe`: the launch, and the reader and writer of the pipes it made.
const PIPE_USERS: &[&str] = &["iris-cdp/src/actor.rs", "iris-cdp/src/browser.rs"];

/// Files outside `iris-os` and off [`PIPE_USERS`] whose code reaches the pipes, by path or through a `use` list.
fn opens_the_pipe_unlisted<'a>(files: &'a [(String, String)]) -> Vec<&'a str> {
    files
        .iter()
        .filter(|(p, _)| !p.starts_with("iris-os/") && !PIPE_USERS.contains(&p.as_str()))
        .filter(|(_, t)| code_lines(t).iter().any(|l| l.contains("iris_os::pipe") || l.contains("Pipes::make(") || (l.contains("iris_os::{") && l.contains("pipe"))))
        .map(|(p, _)| p.as_str())
        .collect()
}

#[test]
fn only_the_launch_and_the_reader_reach_the_browser_pipe() {
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates_dir()).unwrap().flatten() {
        sources(&krate.path().join("src"), &mut files);
    }
    let files: Vec<(String, String)> = files.iter().map(|f| (f.strip_prefix(crates_dir()).unwrap().to_string_lossy().replace('\\', "/"), std::fs::read_to_string(f).unwrap())).collect();
    assert_eq!(opens_the_pipe_unlisted(&files), Vec::<&str>::new(), "a new door to a browser pipe: launch through `iris_cdp::Browser`, which takes the sandbox pin");
    for user in PIPE_USERS {
        assert!(files.iter().any(|(p, t)| p == user && t.contains("iris_os::pipe")), "{user} no longer names the pipes: the list is stale");
    }
    for body in ["let p = iris_os::pipe::Pipes::make()?;", "use iris_os::{pipe, spawn};", "let p = Pipes::make()?;", "use iris_os::pipe as chrome;"] {
        let planted = vec![("iris-ritual/src/x.rs".to_string(), body.to_string())];
        assert_eq!(opens_the_pipe_unlisted(&planted), vec!["iris-ritual/src/x.rs"], "{body}");
    }
    let prose = vec![("iris-ritual/src/x.rs".to_string(), "// iris_os::pipe in prose".to_string())];
    assert!(opens_the_pipe_unlisted(&prose).is_empty());
}
