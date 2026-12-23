//! The planted pages and the graduation ledger, carried INSIDE the binary (cutover: the frozen Python tree is retiring, and a copy of the binary outside a checkout
//! must judge exactly as the checkout's build does).
//!
//! Until now a shipped binary found `iris/planted/` and `iris/graduation.json` by walking up from its own executable to a checkout. A binary copied elsewhere found
//! nothing, so every page-check `fail:` was demoted to `unverified:unproven-check` (its planted-defect proof "was missing") and `iris checks --list` exited 1. Now the
//! bytes are compiled in from this crate's `assets/` (`include_bytes!`, one copy in the Rust tree: the frozen Python's `iris/planted/` and `iris/graduation.json` are a second, retiring copy that `rust/crates/iris/tests/frozen_copies.rs` holds byte-identical until that tree is deleted), and nothing is read from a checkout.
//!
//! **How a path names them.** The consumers (`checks::gate`, the proof's loopback server, `graduation`) take a directory and a ledger path, as they always did. An
//! embedded place is a path under [`ROOT`], a relative path whose first component holds a NUL, so no file system call can ever reach a real file by it: every read goes
//! through [`read`], [`is_file`] and [`list_dir`] here, which answer from the compiled-in table when the path is under the root and from the file system otherwise (a conformance
//! build and the tests still name real directories). A planted page's id is still `fixture:iris/planted/<name>`, as the checkout's was: the root stands where the checkout did.
//!
//! **What is not embedded.** A `fixture:` row of the ledger names a page in a checkout (`iris/graduation.rs::check_fixture_file`); the shipped ledger holds none, and
//! [`tests::the_embedded_ledger_loads_clean_under_the_embedded_places`] fails the build of one that does, because a binary with no checkout cannot show the page and would
//! read the whole ledger as untrusted. The ledger is read only: `graduation record` cannot append to a binary ([`is_embedded_ledger`], refused before any browser runs).

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// The first component of every embedded path. It holds a NUL, which no file system accepts in a name.
pub const ROOT: &str = "\0iris-embedded";

/// `assets/planted/<name>` of this crate, byte for byte, in the order of the directory listing (the planted pages of the ledger's `fixture:iris/planted/<name>` ids).
const PLANTED: [(&str, &[u8]); 11] = [
    ("contrast.must-fail.html", include_bytes!("../assets/planted/contrast.must-fail.html")),
    ("contrast.must-pass.html", include_bytes!("../assets/planted/contrast.must-pass.html")),
    ("images.must-fail.html", include_bytes!("../assets/planted/images.must-fail.html")),
    ("images.must-pass.html", include_bytes!("../assets/planted/images.must-pass.html")),
    ("occluded.must-fail.html", include_bytes!("../assets/planted/occluded.must-fail.html")),
    ("occluded.must-pass.html", include_bytes!("../assets/planted/occluded.must-pass.html")),
    ("overflow.must-fail.html", include_bytes!("../assets/planted/overflow.must-fail.html")),
    ("overflow.must-pass.html", include_bytes!("../assets/planted/overflow.must-pass.html")),
    ("unlabeled.button.must-fail.html", include_bytes!("../assets/planted/unlabeled.button.must-fail.html")),
    ("unlabeled.field.must-fail.html", include_bytes!("../assets/planted/unlabeled.field.must-fail.html")),
    ("unlabeled.must-pass.html", include_bytes!("../assets/planted/unlabeled.must-pass.html")),
];

/// The tracked ledger (`assets/graduation.json` of this crate).
const LEDGER: &[u8] = include_bytes!("../assets/graduation.json");

/// The embedded stand-in for the checkout.
#[must_use]
pub fn root() -> PathBuf {
    PathBuf::from(ROOT)
}

/// The embedded stand-in for `<checkout>/iris/planted`.
#[must_use]
pub fn planted_dir() -> PathBuf {
    root().join("iris").join("planted")
}

/// The embedded stand-in for `<checkout>/iris/graduation.json`.
#[must_use]
pub fn ledger_path() -> PathBuf {
    root().join("iris").join("graduation.json")
}

/// Does `p` name something compiled in?
#[must_use]
pub fn is_embedded(p: &Path) -> bool {
    p.starts_with(ROOT)
}

/// Is `p` the compiled-in ledger (which cannot be written)?
#[must_use]
pub fn is_embedded_ledger(p: &Path) -> bool {
    p == ledger_path()
}

fn embedded_bytes(p: &Path) -> Option<&'static [u8]> {
    if p == ledger_path() {
        return Some(LEDGER);
    }
    let name = p.strip_prefix(planted_dir()).ok()?;
    let name = name.to_str()?;
    PLANTED.iter().find(|(n, _)| *n == name).map(|(_, b)| *b)
}

/// `std::fs::read`, or the compiled-in bytes when `p` is under [`ROOT`] (a name that is not embedded is `NotFound`, never a file system call).
///
/// # Errors
/// The file system's, or `NotFound` for an embedded name that is not there.
pub fn read(p: &Path) -> io::Result<Vec<u8>> {
    if is_embedded(p) {
        return embedded_bytes(p).map(<[u8]>::to_vec).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not among the pages compiled into this binary"));
    }
    std::fs::read(p)
}

/// `Path::is_file`, or "is compiled in" under [`ROOT`].
#[must_use]
pub fn is_file(p: &Path) -> bool {
    if is_embedded(p) {
        return embedded_bytes(p).is_some();
    }
    p.is_file()
}

/// The names in a directory (unsorted, files and directories alike on disk), or the compiled-in planted pages for the embedded directory. `None` when it cannot be listed.
#[must_use]
pub fn list_dir(dir: &Path) -> Option<Vec<OsString>> {
    if is_embedded(dir) {
        return (dir == planted_dir()).then(|| PLANTED.iter().map(|(n, _)| OsString::from(n)).collect());
    }
    Some(std::fs::read_dir(dir).ok()?.filter_map(Result::ok).map(|e| e.file_name()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graduation::{self, Ctx};
    use iris_state::dirs::ProcessEnv;

    #[test]
    fn the_embedded_pages_and_ledger_are_the_files_of_this_crates_assets_directory() {
        // the control that the table was not edited by hand, over the Rust tree's own copy (the frozen Python's `iris/planted/` is compared in `rust/crates/iris/tests/frozen_copies.rs`)
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
        let on_disk = dir.join("planted");
        let mut disk: Vec<String> = std::fs::read_dir(&on_disk).expect("assets/planted is in the crate").flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        disk.sort();
        let mut have: Vec<String> = PLANTED.iter().map(|(n, _)| (*n).to_string()).collect();
        have.sort();
        assert_eq!(have, disk, "assets/planted holds a page that is not compiled in, or the other way round");
        for (n, b) in PLANTED {
            assert_eq!(std::fs::read(on_disk.join(n)).unwrap(), b, "{n}");
        }
        assert_eq!(std::fs::read(dir.join("graduation.json")).unwrap(), LEDGER);
    }

    #[test]
    fn the_embedded_pages_are_exactly_the_ones_the_registry_names() {
        let mut want: Vec<String> = Vec::new();
        for n in crate::checks::names() {
            let spec = crate::checks::get(n).unwrap();
            want.extend(spec.fixtures_fail.iter().map(|f| (*f).to_string()));
            want.push(spec.fixtures_pass.to_string());
        }
        want.sort();
        let mut have: Vec<String> = list_dir(&planted_dir()).unwrap().into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        have.sort();
        assert_eq!(have, want, "every registered fixture is compiled in, and nothing else is");
        assert!(crate::checks::assert_fixtures(&planted_dir()).is_ok(), "the proof's own presence check passes over the embedded directory");
    }

    #[test]
    fn an_embedded_path_never_reaches_the_file_system_and_a_real_one_still_does() {
        assert!(is_embedded(&planted_dir()) && !is_embedded(Path::new("/tmp")) && !is_embedded(Path::new("iris-embedded")));
        assert_eq!(read(&planted_dir().join("nope.html")).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(read(&planted_dir().join("../graduation.json")).unwrap_err().kind(), io::ErrorKind::NotFound, "no climbing out of the table");
        assert!(!is_file(&planted_dir()) && is_file(&planted_dir().join("contrast.must-fail.html")) && is_file(&ledger_path()));
        assert!(list_dir(&root().join("iris")).is_none());
        let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(is_file(&here) && read(&here).is_ok());
        assert!(list_dir(Path::new("/nonexistent-iris-dir")).is_none());
    }

    #[test]
    fn the_embedded_ledger_loads_clean_under_the_embedded_places() {
        let env = ProcessEnv;
        let ctx = Ctx::new(&env, ledger_path(), planted_dir(), root());
        let loaded = graduation::load(&ctx, &ctx.ledger).expect("the ledger this binary carries must validate with no checkout beside it");
        assert!(loaded.get("pages").is_some());
        let (ids, hashes) = graduation::planted_seen(&ctx);
        assert!(ids.contains("fixture:iris/planted/contrast.must-fail.html"), "a planted page keeps the id the checkout gave it: {ids:?}");
        assert_eq!(ids.len(), PLANTED.len());
        assert!(hashes.len() >= PLANTED.len());
    }

    #[test]
    fn a_fail_keeps_its_verdict_over_the_embedded_pages_and_is_demoted_over_a_directory_that_holds_none() {
        let fail = || {
            iris_verdict::Value::dict(vec![
                ("verdict".to_string(), iris_verdict::Value::Str("fail:contrast".to_string())),
                ("reason".to_string(), iris_verdict::Value::Str("low contrast".to_string())),
            ])
        };
        let mut kept = fail();
        crate::checks::gate(&mut kept, &planted_dir());
        assert_eq!(kept.get("verdict").and_then(iris_verdict::Value::as_str), Some("fail:contrast"), "the proof is compiled in: nothing is missing");
        let mut demoted = fail();
        crate::checks::gate(&mut demoted, Path::new("/nonexistent-iris-planted"));
        assert_ne!(demoted.get("verdict").and_then(iris_verdict::Value::as_str), Some("fail:contrast"), "a proof that is not there still demotes (fail closed)");
    }

    struct NeverRuns;
    impl graduation::Verifier for NeverRuns {
        fn verify(&mut self, _: &str, _: &str, _: bool) -> Result<(iris_verdict::Value, Option<String>), graduation::LedgerError> {
            panic!("a record the ledger cannot keep must be refused before any browser runs");
        }
        fn fetch_raw(&mut self, _: &str) -> Option<Vec<u8>> {
            panic!("nothing is fetched either");
        }
    }

    /// A browser that read the page and found the check quiet (`pass`), and a page the caller names as its DOM; `served` is what a raw fetch of the url returns.
    struct Quiet {
        dom: &'static str,
        served: Option<Vec<u8>>,
        ran: usize,
    }
    impl graduation::Verifier for Quiet {
        fn verify(&mut self, _: &str, _: &str, _: bool) -> Result<(iris_verdict::Value, Option<String>), graduation::LedgerError> {
            self.ran += 1;
            let verdict = iris_verdict::Value::dict(vec![("verdict".to_string(), iris_verdict::Value::Str("pass".to_string())), ("reason".to_string(), iris_verdict::Value::Null)]);
            Ok((verdict, Some(self.dom.to_string())))
        }
        fn fetch_raw(&mut self, _: &str) -> Option<Vec<u8>> {
            self.served.clone()
        }
    }

    fn args(extra: &[&str]) -> Vec<String> {
        ["contrast", "--url", "https://example.com/unseen", "--label", "clean", "--label-source", "human"].iter().chain(extra.iter()).map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn record_with_no_ledger_named_is_refused_before_any_run_and_says_to_pass_one() {
        let env = ProcessEnv;
        let ctx = Ctx::new(&env, ledger_path(), planted_dir(), root());
        let out = graduation::cmd_record(&ctx, &args(&[]), &mut NeverRuns);
        assert_eq!(out.code, 1, "{out:?}");
        assert!(out.stderr.starts_with("refused: this iris carries its graduation ledger inside the binary"), "{}", out.stderr);
        assert!(out.stderr.contains("--ledger PATH") && out.stderr.contains("the next build embeds"), "{}", out.stderr);
        assert!(graduation::append(&ctx, &iris_verdict::Value::Null).is_err(), "the append door refuses too");
        // status reads it, and says nothing is wrong with it
        let status = graduation::cmd_status(&ctx, &["--json".to_string()]);
        assert_eq!(status.code, 0, "{status:?}");
        assert!(!status.stdout.contains("\"ledger_error\": \""), "{}", status.stdout);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-ledger-flag-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn record_with_a_named_ledger_runs_the_proof_and_appends_there_and_only_there() {
        let env = ProcessEnv;
        let ctx = Ctx::new(&env, ledger_path(), planted_dir(), root());
        let dir = temp_dir("write");
        let ledger = dir.join("graduation.json");
        let named = args(&["--ledger", ledger.to_str().unwrap()]);
        // --dry-run with a ledger writes nothing, as without one
        let mut v = Quiet { dom: "<html><body>an unseen page</body></html>", served: None, ran: 0 };
        let mut dry_args = named.clone();
        dry_args.push("--dry-run".to_string());
        let dry = graduation::cmd_record(&ctx, &dry_args, &mut v);
        assert_eq!((dry.code, v.ran), (0, 1), "{dry:?}");
        assert!(!ledger.exists(), "a dry run wrote the ledger");
        // the real record: the browser proof ran, the row is appended to the named file and is the row's shape
        let out = graduation::cmd_record(&ctx, &named, &mut v);
        assert_eq!((out.code, v.ran), (0, 2), "{out:?}");
        let on_disk = graduation::load(&Ctx::new(&env, ledger.clone(), planted_dir(), dir.clone()), &ledger).expect("the written ledger validates");
        let pages = match on_disk.get("pages") {
            Some(iris_verdict::Value::List(l)) => l.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(pages.len(), 1);
        for key in ["check", "page", "kind", "content_sha256", "label", "label_source", "observed", "fired", "result", "date", "iris", "run_at", "run_sha256"] {
            assert!(pages[0].get(key).is_some(), "the row lacks {key}: {:?}", pages[0]);
        }
        assert_eq!(pages[0].get("result").and_then(iris_verdict::Value::as_str), Some("pass"));
        // the same page again is refused BEFORE the browser runs (already seen), as the frozen Python refuses it
        let again = graduation::cmd_record(&ctx, &named, &mut v);
        assert_eq!(again.code, 1, "{again:?}");
        assert!(again.stderr.starts_with("refused: "), "{}", again.stderr);
        assert_eq!(v.ran, 2, "a refused record ran no browser");
        // the binary's own ledger was never touched, and nothing but the ledger and its lock sidecar is in the directory
        assert_eq!(read(&ledger_path()).unwrap(), LEDGER);
        let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert!(left.iter().all(|n| n == "graduation.json" || n == "graduation.json.lock"), "{left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_named_ledger_still_refuses_a_planted_page_and_a_row_that_is_not_the_runs() {
        let env = ProcessEnv;
        let ctx = Ctx::new(&env, ledger_path(), planted_dir(), root());
        let dir = temp_dir("refuse");
        let ledger = dir.join("graduation.json");
        let named = args(&["--ledger", ledger.to_str().unwrap()]);
        // a url that serves a planted fixture is refused before the browser, whatever ledger is named
        let mut v = Quiet { dom: "<html></html>", served: Some(read(&planted_dir().join("contrast.must-fail.html")).unwrap()), ran: 0 };
        let out = graduation::cmd_record(&ctx, &named, &mut v);
        assert_eq!((out.code, v.ran), (1, 0), "{out:?}");
        assert!(out.stderr.contains("serves one of the planted fixtures"), "{}", out.stderr);
        assert!(!ledger.exists());
        // a result typed by hand is refused as ever, and a ledger that is not a ledger is never overwritten
        let mut hand = named.clone();
        hand.extend(["--result".to_string(), "pass".to_string()]);
        assert_eq!(graduation::cmd_record(&ctx, &hand, &mut NeverRuns).code, 2);
        std::fs::write(&ledger, "not a ledger").unwrap();
        let mut quiet = Quiet { dom: "<html><body>another</body></html>", served: None, ran: 0 };
        let out = graduation::cmd_record(&ctx, &named, &mut quiet);
        assert_eq!(out.code, 1, "{out:?}");
        assert_eq!(std::fs::read(&ledger).unwrap(), b"not a ledger", "a file that is not a ledger is never replaced");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run `git` in `dir`, panicking with the reason when it cannot (this test needs git: it fails, never skips).
    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git").arg("-C").arg(dir).args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]).args(args).output().expect("git must be installed for this test");
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn a_row_names_the_build_that_ran_the_proof_never_the_git_state_of_the_ledgers_checkout() {
        let env = ProcessEnv;
        let ctx = Ctx::new(&env, ledger_path(), planted_dir(), root());
        let dir = temp_dir("provenance");
        std::fs::create_dir_all(dir.join("iris")).unwrap();
        git(&dir, &["init", "-q"]);
        std::fs::write(dir.join("README"), "x").unwrap();
        git(&dir, &["add", "README"]);
        git(&dir, &["commit", "-q", "-m", "x"]);
        let sha = git(&dir, &["rev-parse", "--short", "HEAD"]);
        // a dirty tree too: neither the sha nor the dirty flag of the LEDGER's checkout is the code's
        std::fs::write(dir.join("stray"), "y").unwrap();
        let ledger = dir.join("iris/graduation.json");
        let mut v = Quiet { dom: "<html><body>an unseen page for provenance</body></html>", served: None, ran: 0 };
        let out = graduation::cmd_record(&ctx, &args(&["--ledger", ledger.to_str().unwrap()]), &mut v);
        assert_eq!(out.code, 0, "{out:?}");
        let loaded = graduation::load(&Ctx::new(&env, ledger.clone(), planted_dir(), dir.clone()), &ledger).unwrap();
        let Some(iris_verdict::Value::List(pages)) = loaded.get("pages") else { panic!("{loaded:?}") };
        let iris = pages[0].get("iris").and_then(iris_verdict::Value::as_str).unwrap().to_string();
        assert!(iris.starts_with(env!("CARGO_PKG_VERSION")), "{iris}");
        assert!(!iris.contains(&sha) && !iris.contains("dirty"), "the row borrowed the ledger checkout's git state: {iris} (checkout at {sha})");
        assert_eq!(iris, graduation::iris_version(), "the row says exactly what this binary says it is");
        assert!(iris.contains("unknown-build") || option_env!("IRIS_BUILD_ID").is_some(), "with no build stamp the row says the build is unknown: {iris}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_build_identity_is_the_stamp_the_builder_gave_or_an_explicit_unknown() {
        assert_eq!(graduation::build_identity(None), format!("{}+unknown-build", env!("CARGO_PKG_VERSION")));
        assert_eq!(graduation::build_identity(Some("ab12cd3")), format!("{}+ab12cd3", env!("CARGO_PKG_VERSION")));
        // an empty or blank stamp is no stamp: it never reads as a build
        for blank in ["", "  ", "\n"] {
            assert_eq!(graduation::build_identity(Some(blank)), format!("{}+unknown-build", env!("CARGO_PKG_VERSION")), "{blank:?}");
        }
    }
}
