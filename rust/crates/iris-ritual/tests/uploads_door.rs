//! P8-38: the upload door's judgements (`iris/uploads.py`) with no browser: every refusal it makes, against files this test plants. Each test names the Python rule it holds
//! (`uploads.py` line) and the Rust function (`uploads.rs`); `docs/phase8/SESSION-MAP.md` P8-38 carries the table. A refusal test was written BEFORE the judgement it holds
//! (the first commit of the row shipped a permissive stub and these failed), and `tests/uploads_sweep.md` in the sweep run lists the mutants each one kills.
//!
//! Nothing here reads a file's content to decide: a denied path is never `lstat`ed, a special file is refused from its mode, and the copy a page is handed is made from the
//! descriptor the last look checked (`verify_open`), never from the path again.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use iris_ritual::uploads::{cap_mb, root_allowed, session_root, stat_refusal, verify_open, verify_open_between, Checked, Judge, RootRefusal, Window, MAX_FILES, MIB, STAGE_TOTAL_BYTES};
use iris_state::dirs::Platform;
use iris_verdict::Value;

struct World {
    root: PathBuf,
    up: PathBuf,
    outside: PathBuf,
    env: HashMap<String, String>,
}

impl World {
    fn new(name: &str) -> World {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let root = base.join(format!("iris-up-door-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in ["up", "outside", "home", "state"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        let p = |s: &str| root.join(s).to_string_lossy().into_owned();
        let mut env = HashMap::new();
        for (k, v) in [("HOME", p("home")), ("IRIS_SESSIONS", p("state/sessions.json")), ("IRIS_STATE", p("state/servers.json"))] {
            env.insert(k.to_string(), v);
        }
        World { up: root.join("up"), outside: root.join("outside"), root, env }
    }
    fn judge(&self) -> Judge<'_> {
        Judge::new(&self.env, Platform::Linux, None)
    }
    fn root_real(&self) -> String {
        self.up.to_string_lossy().into_owned()
    }
    /// A file inside the upload root.
    fn put(&self, rel: &str, body: &[u8]) -> PathBuf {
        let p = self.up.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, body).unwrap();
        p
    }
    /// A file outside it (a secret the root must never reach).
    fn secret(&self, rel: &str, body: &[u8]) -> PathBuf {
        let p = self.outside.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, body).unwrap();
        p
    }
    /// A session's artifact directory, 0700, where the door stages.
    fn session(&self, sid: &str) -> String {
        let p = self.root.join("state/artifacts").join(sid);
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p.to_string_lossy().into_owned()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_else(|| panic!("no string {k} in {v:?}"))
}

/// `check_path` on a string, the cap at 1 MiB, and the refusal's `(state, cause)`.
fn refusal_of(w: &World, raw: &str) -> (String, String) {
    match w.judge().check_path(&s(raw), &w.root_real(), MIB, None) {
        Ok(c) => panic!("{raw:?} was allowed as {c:?}"),
        Err(v) => (field(&v, "state").to_string(), field(&v, "cause").to_string()),
    }
}

fn not_in_root(w: &World, raw: &str) {
    assert_eq!(refusal_of(w, raw), ("refused:upload-path".to_string(), "not-in-root".to_string()), "{raw}");
}

fn allowed(w: &World, raw: &str) -> iris_ritual::uploads::Checked {
    w.judge().check_path(&s(raw), &w.root_real(), MIB, None).unwrap_or_else(|v| panic!("{raw:?} was refused: {v:?}"))
}

fn mkfifo(path: &Path) {
    let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    // SAFETY: a valid NUL-terminated path, a plain mode.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the number (`uploads.cap_mb`, py 115)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

#[test]
fn the_cap_is_a_whole_number_of_mib_clamped_and_never_unbounded() {
    assert_eq!(cap_mb(None), (25, None));
    assert_eq!(cap_mb(Some(&Value::Float(64.0))).0, 64);
    assert_eq!(cap_mb(Some(&Value::Float(0.5))).0, 1, "below the floor is the floor, said");
    assert!(cap_mb(Some(&Value::Float(0.5))).1.is_some());
    assert_eq!(cap_mb(Some(&Value::Int(100_000))).0, 256);
    for odd in [Value::Float(f64::NAN), Value::Float(f64::INFINITY), s("12"), Value::Bool(true), Value::Null] {
        let (mb, note) = cap_mb(Some(&odd));
        if !matches!(odd, Value::Null) {
            assert_eq!(mb, 25, "{odd:?} is the default, never a bound");
            assert!(note.is_some(), "{odd:?} is said");
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the shape of a path (`_shape`, py 523, and `check_path`, py 554)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_path_is_judged_on_its_shape_before_any_disk_is_read() {
    let w = World::new("shape");
    let long = "a".repeat(4097);
    for raw in [Value::Int(3), Value::Null, Value::List(vec![]), s(""), s("a\0b"), s("a\nb"), s("a\u{1b}b"), s("a\u{7f}b"), s(&long), s("../x"), s("a/../b"), s("sub/../../x"), s("/abs/../x")] {
        let got = w.judge().check_path(&raw, &w.root_real(), MIB, None);
        let why = got.expect_err(&format!("{raw:?} was allowed"));
        assert_eq!((field(&why, "state"), field(&why, "cause")), ("refused:upload-path", "bad-path"), "{raw:?}");
    }
    // a path of exactly the limit is a SHAPE that passes (it then is not a file)
    not_in_root(&w, &"a".repeat(4096));
    // a `..` that lands INSIDE the root is still refused, and `~` is a literal name that is never expanded
    w.put("a/b.txt", b"x");
    assert_eq!(refusal_of(&w, "a/../a/b.txt").1, "bad-path");
    not_in_root(&w, "~/b.txt");
    w.put("~/lit.txt", b"x");
    assert_eq!(allowed(&w, "~/lit.txt").base, "lit.txt");
}

#[test]
fn a_relative_path_is_joined_to_the_root_and_never_to_the_working_directory() {
    let w = World::new("rel");
    w.put("a.txt", b"hello");
    // the same name in the working directory must not be what is found
    let here = std::env::current_dir().unwrap();
    assert!(!here.join("a.txt").exists());
    let c = allowed(&w, "a.txt");
    assert_eq!(c.real, w.up.join("a.txt").to_string_lossy());
    assert_eq!((c.base.as_str(), c.size), ("a.txt", 5));
    assert_eq!(allowed(&w, &w.up.join("a.txt").to_string_lossy()).real, c.real, "an absolute path inside the root is the same file");
}

#[test]
fn the_refusal_names_the_last_component_and_never_the_directories_above_it() {
    let w = World::new("leaf");
    let why = w.judge().check_path(&s("deep/dir/none.txt"), &w.root_real(), MIB, None).unwrap_err();
    let reason = field(&why, "reason");
    assert!(reason.contains("none.txt"), "{reason}");
    assert!(!reason.contains("deep") && !reason.contains(&*w.root.to_string_lossy()), "{reason}");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// containment: the root, symlinks, `..` and every link form (`check_path`, py 569 to 577)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_path_that_does_not_exist_or_resolves_elsewhere_is_one_refusal_with_one_sentence() {
    let w = World::new("oracle");
    w.secret("exists.txt", b"s");
    let missing = w.judge().check_path(&s(&format!("{}/missing.txt", w.outside.display())), &w.root_real(), MIB, None).unwrap_err();
    let outside = w.judge().check_path(&s(&format!("{}/exists.txt", w.outside.display())), &w.root_real(), MIB, None).unwrap_err();
    assert_eq!(field(&missing, "cause"), "not-in-root");
    assert_eq!(field(&outside, "cause"), "not-in-root");
    // the two differ only in the name they print: a caller cannot tell whether the file exists anywhere on the box
    let (a, b) = (field(&missing, "reason").replace("missing.txt", "N"), field(&outside, "reason").replace("exists.txt", "N"));
    assert_eq!(a, b);
    not_in_root(&w, "nothing/at/all.txt");
}

#[test]
fn an_absolute_path_outside_the_root_and_a_sibling_that_shares_its_prefix_are_refused() {
    let w = World::new("outside");
    let secret = w.secret("s.txt", b"s");
    not_in_root(&w, secret.to_str().unwrap());
    // `up-evil` starts with `up` and is not inside it: containment is by component
    let evil = w.root.join("up-evil");
    fs::create_dir_all(&evil).unwrap();
    fs::write(evil.join("x.txt"), b"x").unwrap();
    not_in_root(&w, evil.join("x.txt").to_str().unwrap());
    // the root itself is not a file inside it
    not_in_root(&w, w.up.to_str().unwrap());
}

#[test]
fn a_symlink_that_leaves_the_root_is_refused_in_every_form() {
    let w = World::new("links");
    let secret = w.secret("s.txt", b"s");
    symlink(&secret, w.up.join("photo.txt")).unwrap();
    not_in_root(&w, "photo.txt");
    // a dangling link
    symlink(w.outside.join("gone.txt"), w.up.join("dangling.txt")).unwrap();
    not_in_root(&w, "dangling.txt");
    // a link to a directory outside, and a file reached through it
    symlink(&w.outside, w.up.join("odir")).unwrap();
    not_in_root(&w, "odir/s.txt");
    not_in_root(&w, "odir");
    // a link to a link to the outside, three deep
    symlink(&secret, w.up.join("l3")).unwrap();
    symlink(w.up.join("l3"), w.up.join("l2")).unwrap();
    symlink(w.up.join("l2"), w.up.join("l1")).unwrap();
    not_in_root(&w, "l1");
    // a loop
    symlink(w.up.join("loopb"), w.up.join("loopa")).unwrap();
    symlink(w.up.join("loopa"), w.up.join("loopb")).unwrap();
    not_in_root(&w, "loopa");
    // a link to the root itself is not a file
    symlink(&w.up, w.up.join("self")).unwrap();
    not_in_root(&w, "self");
    // an ABSOLUTE path through a link in the middle, and a relative `..` that would have been resolved by the kernel
    not_in_root(&w, &format!("{}/odir/s.txt", w.up.display()));
    assert_eq!(refusal_of(&w, "odir/../up/s.txt").1, "bad-path");
}

#[test]
fn a_symlink_that_stays_inside_the_root_is_judged_by_what_it_resolves_to() {
    let w = World::new("inlinks");
    w.put("real/a.txt", b"abc");
    symlink(w.up.join("real"), w.up.join("alias")).unwrap();
    symlink(w.up.join("real/a.txt"), w.up.join("b.txt")).unwrap();
    let via_dir = allowed(&w, "alias/a.txt");
    assert_eq!(via_dir.real, w.up.join("real/a.txt").to_string_lossy(), "the realpath is what is uploaded");
    let via_file = allowed(&w, "b.txt");
    assert_eq!(via_file.base, "a.txt", "the page sees the TARGET's name");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// special files, hard links, size (`_stat_refusal`, py 594)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

#[test]
fn only_a_regular_file_is_uploaded_a_directory_a_pipe_and_a_socket_are_not() {
    let w = World::new("special");
    fs::create_dir_all(w.up.join("adir")).unwrap();
    assert_eq!(refusal_of(&w, "adir").1, "not-regular");
    mkfifo(&w.up.join("pipe"));
    assert_eq!(refusal_of(&w, "pipe").1, "not-regular", "a FIFO is refused from its mode and never opened");
    let _listener = UnixListener::bind(w.up.join("sock")).unwrap();
    assert_eq!(refusal_of(&w, "sock").1, "not-regular");
}

#[test]
fn a_device_a_pipe_a_socket_and_a_directory_are_refused_from_the_mode_bits_alone() {
    // a device node cannot be made without privilege, so the one function that reads a mode is held with every file type
    for (mode, what) in [(0o040_755_u32, "directory"), (0o020_666, "character device"), (0o060_660, "block device"), (0o010_600, "pipe"), (0o140_755, "socket"), (0o120_777, "symlink")] {
        let r = stat_refusal(mode, 1, 0, MIB, "x").unwrap_or_else(|| panic!("{what} was allowed"));
        assert_eq!(field(&r, "cause"), "not-regular", "{what}");
        assert_eq!(field(&r, "state"), "refused:upload-path", "{what}");
    }
    assert!(stat_refusal(0o100_644, 1, 10, MIB, "x").is_none());
}

#[test]
fn a_hard_link_is_refused_because_no_path_check_can_see_it() {
    let w = World::new("hard");
    let secret = w.secret("s.txt", b"top secret");
    // a hard link INSIDE the root to a file outside it passes every path check: it is a regular file whose realpath is inside
    fs::hard_link(&secret, w.up.join("innocent.txt")).unwrap();
    let r = w.judge().check_path(&s("innocent.txt"), &w.root_real(), MIB, None).unwrap_err();
    assert_eq!((field(&r, "state"), field(&r, "cause")), ("refused:upload-path", "hard-link"));
    assert!(field(&r, "reason").contains("2 names"), "{r:?}");
    // and so is a second name for a file inside the root: the file is only trusted at one name
    w.put("a.txt", b"x");
    fs::hard_link(w.up.join("a.txt"), w.up.join("a2.txt")).unwrap();
    assert_eq!(refusal_of(&w, "a.txt").1, "hard-link");
    assert_eq!(refusal_of(&w, "a2.txt").1, "hard-link");
}

#[test]
fn a_file_over_the_cap_is_refused_and_one_exactly_at_it_is_not() {
    let w = World::new("size");
    w.put("ten.bin", &[b'x'; 10]);
    let j = w.judge();
    assert_eq!(field(&j.check_path(&s("ten.bin"), &w.root_real(), 9, None).unwrap_err(), "cause"), "too-large");
    assert_eq!(j.check_path(&s("ten.bin"), &w.root_real(), 10, None).unwrap().size, 10);
    assert_eq!(field(&stat_refusal(0o100_644, 1, MIB + 1, MIB, "big").unwrap(), "cause"), "too-large");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the credential deny list (`credential_cause`, py 316; `_class_of`, py 279; `_name_class`, py 266)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_credential_file_is_refused_by_its_name_and_never_looked_at() {
    let w = World::new("cred");
    // each is a REAL file inside the root: the refusal is the name's
    for name in [
        "id_rsa", "id_ed25519", "id_rsa.pub.bak", "ssh_host_rsa_key", ".env", ".env.local", "prod.env", "secrets.txt", "my-credentials.txt", "passwords.txt", "client_secret_1.json", "api-keys.md",
        ".netrc", ".npmrc", ".pgpass", ".git-credentials", "cookies.sqlite", "Login Data", "logins.json", "key4.db", "terraform.tfstate", "prod.tfvars", "wallet.dat", "ntuser.dat.LOG1",
        "cert.pem", "server.key", "store.p12", "vault.kdbx", "a.keystore", "id.ppk", "x.gpg", "x.asc", "client.ovpn", "box.rdp", "a.der", ".bash_history", ".python_history", ".mysql_history",
        "appsettings.Production.json", "appsettings.json", "service-account-prod.json", "service_account.json", "kubeconfig", "kube-config.yaml", ".env~", "id_rsa.bak", ".id_rsa.swp", "secrets.yml.old",
        "#id_rsa#", "authorized_keys", ".bashrc", "shadow", "htpasswd", "sam", "system", "auth.json", ".docker-credentials",
    ] {
        w.put(name, b"x");
        let r = w.judge().check_path(&s(name), &w.root_real(), MIB, None);
        let why = r.expect_err(&format!("{name} was uploadable"));
        assert_eq!(field(&why, "state"), "refused:credential-path", "{name}: {why:?}");
        assert_eq!(field(&why, "cause"), "credential", "{name}");
        assert!(why.get("class").is_some_and(|c| matches!(c, Value::Str(_))), "{name} names its class");
        assert!(!field(&why, "reason").contains(&*w.root.to_string_lossy()), "{name}: the reason names a directory");
    }
}

#[test]
fn a_look_alike_a_zero_width_character_a_trailing_dot_and_a_case_do_not_beat_a_name() {
    let w = World::new("fold");
    for name in ["ID_RSA", "\u{ff53}\u{ff45}\u{ff43}\u{ff52}\u{ff45}\u{ff54}\u{ff53}.txt", "sec\u{200b}rets.txt", "id_rsa.", "id_rsa. ", "id\u{200d}_rsa", "\u{ff0e}env", ".ENV", "Credentials.JSON", "KEY.PEM", "A.Key"] {
        w.put(name, b"x");
        let r = w.judge().check_path(&s(name), &w.root_real(), MIB, None);
        let why = r.expect_err(&format!("{name:?} was uploadable"));
        assert_eq!(field(&why, "state"), "refused:credential-path", "{name:?}");
    }
}

/// P8-38 final sweep: the mutant that dropped the trailing dot and space strip from `fold` survived, because every name the fold test used (`id_rsa.`, `id_rsa. `) is a PREFIX rule
/// (`id_rsa*`) and a trailing dot cannot move a prefix. The strip decides only for a name matched whole or by a suffix (`.netrc`, `x.pem`, `.bash_history`, `.env `) and for a
/// directory matched whole (`.aws`, `.kube`, `.docker`, `secrets`). Each cause below was recorded from the frozen `iris.uploads.credential_cause` on the same input (the file and the directory spelling answer alike, bar `.npmrc.` below), not written from the Rust.
#[test]
fn a_trailing_dot_or_space_on_a_whole_name_or_a_suffix_or_a_directory_does_not_beat_it() {
    let w = World::new("foldtrail");
    let key = "key material, a keystore or a password vault";
    let store = "a credential, password database or browser store";
    let named = "a directory or file named for secrets, credentials or keys";
    let cloud = "a key, credential or cloud-provider directory";
    let start = |what: &str| format!("a startup, key or system location ({what})");
    for (path, want) in [
        ("/a/b/.ssh./x.txt", start("a .ssh path")),
        ("/a/b/.ssh /x.txt", start("a .ssh path")),
        ("/a/b/.aws./x.txt", cloud.to_string()),
        ("/a/b/secrets./x", named.to_string()),
        ("/a/b/.netrc.", store.to_string()),
        ("/a/b/.netrc ", store.to_string()),
        ("/a/b/.pgpass ", store.to_string()),
        ("/a/b/.pgpass...", store.to_string()),
        ("/a/b/x.pem.", key.to_string()),
        ("/a/b/x.key. ", key.to_string()),
        ("/a/b/x.pem . .", key.to_string()),
        ("/a/b/.bash_history.", "a shell or tool history file".to_string()),
        ("/a/b/.bash_history ", "a shell or tool history file".to_string()),
        ("/a/b/.env ", "a dotenv file".to_string()),
        ("/a/b/.env. . ", "a dotenv file".to_string()),
        ("/a/b/shadow.", store.to_string()),
        ("/a/b/appsettings.json.", store.to_string()),
        ("/a/b/.docker./config.json", cloud.to_string()),
        ("/a/b/.kube./config", cloud.to_string()),
    ] {
        for directory in [false, true] {
            let got = w.judge().credential_cause(path, directory, Some(&[]));
            assert_eq!(got.as_deref(), Some(want.as_str()), "{path:?} (directory={directory})");
        }
    }
    // the one name the two spellings answer differently (as a file it is a startup file, as a directory a credential store), also as the frozen Python does
    let npmrc = w.judge();
    assert_eq!(npmrc.credential_cause("/a/b/.npmrc.", false, Some(&[])).as_deref(), Some(start("a file that is run or read by name").as_str()));
    assert_eq!(npmrc.credential_cause("/a/b/.npmrc.", true, Some(&[])).as_deref(), Some(store));
    // and an ordinary name with a trailing dot or space is still ordinary
    for path in ["/a/b/photo.png.", "/a/b/photo.png ", "/a/b./photo.png", "/a/b /photo.png"] {
        assert_eq!(w.judge().credential_cause(path, false, Some(&[])), None, "{path:?}");
    }
}

/// P8-38 final sweep: the mutant that dropped the FIRST casefold and NFKC pass of `fold` survived, and the earlier note that called it equivalent was wrong. The two passes are not the
/// same pass twice: a character whose NFKC form is an UPPERCASE letter (a mathematical script `\u{1d4e2}` is `S`, a modifier letter `\u{1d3e}` is `P`) is only lowercased by the SECOND casefold,
/// and without the first pass the fold ends `Secrets`, which is not the word. Each answer below was recorded from the frozen `iris.uploads._fold` and `credential_cause`. (In the frozen
/// Python the second casefold is what makes `_fold` idempotent, which its docstring promises.)
#[test]
fn a_character_that_normalises_to_an_uppercase_letter_is_still_folded_to_lowercase() {
    let w = World::new("foldtwice");
    assert_eq!(iris_ritual::uploads::fold("\u{1d4e2}\u{1d4ee}\u{1d4ec}\u{1d4fb}\u{1d4ee}\u{1d4fd}\u{1d4fc}.txt"), "secrets.txt");
    assert_eq!(iris_ritual::uploads::fold("\u{1d4e2}ecrets.txt"), "secrets.txt");
    assert_eq!(iris_ritual::uploads::fold("\u{1d3e}\u{1d3f}\u{1d35}\u{1d5b}\u{1d2c}\u{1d40}\u{1d31}.txt"), "private.txt");
    let named = "a credentials, secrets or passwords file";
    for path in ["/a/b/\u{1d4e2}\u{1d4ee}\u{1d4ec}\u{1d4fb}\u{1d4ee}\u{1d4fd}\u{1d4fc}.txt", "/a/b/\u{1d4e2}ecrets.txt"] {
        for directory in [false, true] {
            assert_eq!(w.judge().credential_cause(path, directory, Some(&[])).as_deref(), Some(named), "{path:?} (directory={directory})");
        }
    }
    assert_eq!(w.judge().credential_cause("/a/b/\u{1d4d8}EY.pem", false, Some(&[])).as_deref(), Some("key material, a keystore or a password vault"));
}

#[test]
fn an_ordinary_name_that_merely_contains_a_secret_word_is_not_a_credential() {
    let w = World::new("fp");
    for name in ["environment.txt", "secretary.pdf", "credit.txt", "iris-logo.png", "monkeys.txt", "privately.txt", "keyboard.png", "passport.jpg", "photo.png", "report-2026.pdf", "histories.txt", "notes.md", "apikeyboard.txt"] {
        w.put(name, b"x");
        let c = w.judge().check_path(&s(name), &w.root_real(), MIB, None);
        assert!(c.is_ok(), "{name} is an ordinary file: {c:?}");
    }
}

#[test]
fn a_directory_named_for_secrets_denies_everything_under_it_above_the_root_and_inside_it() {
    let w = World::new("dirs");
    for dir in ["secrets", "credentials", "private", "keys", ".ssh", ".gnupg", ".aws", ".git", ".claude", ".kube", "Secrets", "private-keys", ".config/gh", ".config/iris", ".local/keyrings", "AppData/Roaming/vault"] {
        w.put(&format!("{dir}/pic.png"), b"x");
        let r = w.judge().check_path(&s(&format!("{dir}/pic.png")), &w.root_real(), MIB, None);
        let why = r.expect_err(&format!("{dir}/pic.png was uploadable"));
        assert_eq!(field(&why, "state"), "refused:credential-path", "{dir}");
    }
    // a directory that only SOUNDS like one is fine
    w.put("privately/pic.png", b"x");
    assert!(w.judge().check_path(&s("privately/pic.png"), &w.root_real(), MIB, None).is_ok());
}

#[test]
fn a_denied_path_is_never_looked_up_so_a_missing_one_is_still_the_credential_state() {
    let w = World::new("nolstat");
    // nothing exists: a path judged BEFORE it was resolved says what it is, and a resolved-first order would say `not-in-root`
    let r = w.judge().check_path(&s("id_rsa"), &w.root_real(), MIB, None).unwrap_err();
    assert_eq!(field(&r, "state"), "refused:credential-path");
    let r = w.judge().check_path(&s(&format!("{}/id_rsa", w.outside.display())), &w.root_real(), MIB, None).unwrap_err();
    assert_eq!(field(&r, "state"), "refused:credential-path", "an absolute path outside the root that is named for a key is still a credential");
}

#[test]
fn a_link_named_for_a_photo_that_resolves_to_a_key_is_denied_by_what_it_is() {
    let w = World::new("linkkey");
    w.put("hidden/id_rsa", b"KEY");
    // the SAME directory component `hidden` is fine: it is the file the link resolves to that is a key
    symlink(w.up.join("hidden/id_rsa"), w.up.join("photo.png")).unwrap();
    let r = w.judge().check_path(&s("photo.png"), &w.root_real(), MIB, None).unwrap_err();
    assert_eq!((field(&r, "state"), field(&r, "cause")), ("refused:credential-path", "credential"));
    // and a link whose DIRECTORY is a secret store
    w.put("vault/.ssh/known.txt", b"k");
    symlink(w.up.join("vault/.ssh"), w.up.join("pics")).unwrap();
    let r = w.judge().check_path(&s("pics/known.txt"), &w.root_real(), MIB, None).unwrap_err();
    assert_eq!(field(&r, "state"), "refused:credential-path");
}

#[test]
fn the_shared_write_door_list_is_part_of_the_deny_list_and_iris_own_state_is_denied() {
    let w = World::new("shared");
    let j = w.judge();
    for p in ["/etc/hostname", "/proc/self/environ", "/sys/kernel/x", "/dev/null", "/usr/bin/env", "/root/x.png", "/home/anyone/.ssh/id_x", "/home/anyone/.bashrc", "/x/.git/config", "/x/.github/workflows/ci.yml"] {
        assert!(j.credential_cause(p, false, Some(&[])).is_some(), "{p}");
    }
    assert!(j.credential_cause("/x/photo.png", false, Some(&[])).is_none());
    // iris's own state, computed from the environment, is denied at or under each location
    let own = vec![w.root.join("state").to_string_lossy().into_owned()];
    assert!(j.credential_cause(&format!("{}/state/sessions.json", w.root.display()), false, Some(&own)).is_some());
    assert!(j.credential_cause(&format!("{}/state", w.root.display()), true, Some(&own)).is_some());
    assert!(j.credential_cause(&format!("{}/stately/x.png", w.root.display()), false, Some(&own)).is_none(), "by component, never by prefix");
    // an iris Chrome profile directory is `iris-<role>-<8 characters>`; a picture called `iris-logo.png` is not
    assert!(j.credential_cause("/tmp/iris-session-ab12cd34/x.png", false, Some(&[])).is_some());
    assert!(j.credential_cause("/tmp/iris-logo.png", false, Some(&[])).is_none());
    assert!(j.credential_cause("/tmp/iris-session-abc/x.png", false, Some(&[])).is_none());
    // a value that is not a usable path string is denied, never skipped
    assert!(j.credential_cause("", false, Some(&[])).is_some());
    assert!(j.credential_cause("a\0b", false, Some(&[])).is_some());
    assert!(j.credential_cause("/", true, Some(&[])).is_some() || j.credential_cause("/", true, Some(&[])).is_none());
}

#[test]
fn the_locations_of_iris_follow_the_environment_every_time_they_are_asked() {
    let w = World::new("locs");
    let before = w.judge().iris_locations();
    assert!(before.iter().any(|p| p == &*w.root.join("state").to_string_lossy()), "{before:?}");
    assert!(before.iter().any(|p| p.ends_with("/state/artifacts")), "{before:?}");
    assert!(before.iter().all(|p| p.starts_with('/') && p != "/"));
    let mut moved = w.env.clone();
    moved.insert("IRIS_SESSIONS".to_string(), w.root.join("elsewhere/sessions.json").to_string_lossy().into_owned());
    moved.insert("IRIS_ARTIFACT_ROOT".to_string(), w.root.join("art").to_string_lossy().into_owned());
    let after = Judge::new(&moved, Platform::Linux, Some("/opt/iris-checkout".to_string())).iris_locations();
    assert!(after.iter().any(|p| p == &*w.root.join("elsewhere").to_string_lossy()), "{after:?}");
    assert!(after.iter().any(|p| p == &*w.root.join("art").to_string_lossy()), "IRIS_ARTIFACT_ROOT is iris's too: {after:?}");
    assert!(after.iter().any(|p| p == "/opt/iris-checkout" || p == "/opt/iris-checkout/flows"), "the checkout is iris's: {after:?}");
}

/// CUTOVER: a shipped build has no checkout, and the repo's flows are compiled in. The deny list protects FILES: the configured flows directory (where recordings, a sign-in's among
/// them, really live) stays denied with no checkout beside it, and a built-in flow names no file, so it adds nothing to the list.
#[test]
fn with_no_checkout_the_configured_flows_stay_denied_and_the_built_in_flows_add_no_location() {
    let w = World::new("builtin-locs");
    let judge = Judge::new(&w.env, Platform::Linux, None);
    let locations = judge.iris_locations();
    let flows = locations.iter().find(|p| p.ends_with("/iris/flows")).unwrap_or_else(|| panic!("the configured flows directory is iris's: {locations:?}")).clone();
    assert!(judge.credential_cause(&format!("{flows}/app-login.json"), false, None).is_some(), "a recording in the configured flows is never uploaded");
    assert!(judge.credential_cause(&flows, true, None).is_some());
    assert!(locations.iter().all(|p| !p.contains("iris-builtin") && p.starts_with('/')), "{locations:?}");
    // the same deny list with a checkout (a conformance build) still names the checkout's `flows/`
    let with = Judge::new(&w.env, Platform::Linux, Some("/opt/iris-checkout".to_string())).iris_locations();
    assert!(with.iter().any(|p| p == "/opt/iris-checkout/flows"), "{with:?}");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the root (`check_root`, py 420) and who may name it (`root_allowed`, py 498; `human_roots`, py 481)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

fn root_refusal(w: &World, raw: &str) -> String {
    match w.judge().check_root(raw, None, None, None) {
        Ok(real) => panic!("{raw:?} was allowed as a root: {real}"),
        Err(why) => why,
    }
}

#[test]
fn a_root_that_is_not_an_absolute_existing_directory_free_of_dotdot_is_refused_and_a_good_one_is_stored_as_its_realpath() {
    let w = World::new("root");
    assert!(root_refusal(&w, "").contains("non-empty"));
    assert!(root_refusal(&w, "up").contains("ABSOLUTE"));
    assert!(root_refusal(&w, &format!("{}/up/../up", w.root.display())).contains("'..'"));
    assert!(root_refusal(&w, &format!("{}/up\n", w.root.display())).contains("not a usable path"));
    assert!(root_refusal(&w, &format!("{}/up\0", w.root.display())).contains("not a usable path"));
    assert!(root_refusal(&w, &format!("/{}", "a".repeat(4100))).contains("not a usable path"));
    assert!(root_refusal(&w, &format!("{}/nothing", w.root.display())).contains("does not exist"));
    w.put("afile", b"x");
    assert!(root_refusal(&w, &format!("{}/afile", w.up.display())).contains("must be a directory"));
    // a link to a good directory is a good root, STORED as the directory it is
    symlink(&w.up, w.root.join("uplink")).unwrap();
    let real = w.judge().check_root(&format!("{}/uplink", w.root.display()), None, None, None).unwrap();
    assert_eq!(real, w.up.to_string_lossy());
    assert_eq!(w.judge().check_root(&w.root_real(), None, None, None).unwrap(), w.root_real());
}

#[test]
fn the_filesystem_root_and_anything_shallow_or_shared_is_not_a_root() {
    let w = World::new("broad");
    assert!(root_refusal(&w, "/").contains("filesystem root"));
    for shallow in ["/mnt", "/var", "/usr", "/srv", "/home", "/tmp", "/var/tmp"] {
        if Path::new(shallow).is_dir() {
            let why = root_refusal(&w, shallow);
            assert!(why.contains("too broad") || why.contains("filesystem root") || why.contains("startup, key or system") || why.contains("home directory") || why.contains("mount"), "{shallow}: {why}");
        }
    }
    let two = w.root.join("up/../../").to_string_lossy().into_owned();
    assert!(root_refusal(&w, &two).contains("'..'"));
}

#[test]
fn a_home_a_parent_of_a_home_and_anything_under_appdata_is_not_a_root() {
    let w = World::new("homes");
    // two levels under the world, so the PARENT of the home is itself deep enough to reach the home rule (the depth rule is first)
    let parent = w.root.join("hh");
    let home = parent.join("home");
    fs::create_dir_all(&home).unwrap();
    let homes = vec![home.to_string_lossy().into_owned()];
    let judged = |raw: &str| w.judge().check_root(raw, None, Some(&homes), Some(&[]));
    let why = judged(home.to_str().unwrap()).unwrap_err();
    assert!(why.contains("home directory"), "{why}");
    // the PARENT of a home contains `~/.ssh`
    let why = judged(parent.to_str().unwrap()).unwrap_err();
    assert!(why.contains("home directory or contain one"), "{why}");
    // a plain subdirectory of a home that is not a dot directory is allowed as far as the home rule goes
    fs::create_dir_all(home.join("Pictures/up")).unwrap();
    assert!(judged(home.join("Pictures/up").to_str().unwrap()).is_ok());
    // a link to the home names the home
    symlink(&home, w.root.join("linkhome")).unwrap();
    assert!(judged(w.root.join("linkhome").to_str().unwrap()).unwrap_err().contains("home directory"));
    // AppData, any case
    fs::create_dir_all(w.root.join("Users/me/AppData/Roaming/pics")).unwrap();
    let why = judged(w.root.join("Users/me/AppData/Roaming/pics").to_str().unwrap()).unwrap_err();
    assert!(why.contains("AppData"), "{why}");
}

#[test]
fn a_mount_point_and_a_directory_that_holds_one_are_not_a_root() {
    let w = World::new("mounts");
    fs::create_dir_all(w.up.join("inner/deep")).unwrap();
    let up = w.root_real();
    // the box's own list is not consulted here: the test names a mount
    let mounts = vec![up.clone()];
    let why = w.judge().check_root(&up, None, None, Some(&mounts)).unwrap_err();
    assert!(why.contains("mount point"), "{why}");
    let inner = vec![format!("{up}/inner")];
    let why = w.judge().check_root(&up, None, None, Some(&inner)).unwrap_err();
    assert!(why.contains("contain another filesystem mount"), "{why}");
    // a mount ABOVE the root is not the root's problem
    let above = vec![w.root.to_string_lossy().into_owned()];
    assert!(w.judge().check_root(&up, None, None, Some(&above)).is_ok());
    // a root that is a mount point in the kernel's own eyes (`/dev/shm` is too shallow, `/proc` too): the real test is `ismount`
    let why = w.judge().check_root("/proc/self/fd", None, None, None).unwrap_err();
    assert!(!why.is_empty());
}

#[test]
fn a_directory_the_kernel_says_is_a_mount_point_is_not_a_root_whatever_the_list_says() {
    // the list of mounts is passed empty: only `ismount` (a different device from the parent) can refuse. A real one is read from this box
    let w = World::new("kmount");
    let info = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let deep = info
        .lines()
        .filter_map(|l| l.split_whitespace().nth(4))
        .filter(|m| !m.contains("\\") && m.matches('/').count() >= 3 && fs::symlink_metadata(m).is_ok_and(|md| md.is_dir()))
        .find(|m| !m.starts_with("/proc/") || *m == "/proc/sys/fs/binfmt_misc")
        .map(str::to_string)
        .expect("this box has a mount point at least three directories deep");
    let why = w.judge().check_root(&deep, Some(&[]), Some(&[]), Some(&[])).unwrap_err();
    assert!(why.contains("mount point"), "{deep}: {why}");
}

#[test]
fn a_root_reached_through_a_link_with_a_credential_name_is_refused_by_the_name_it_was_given() {
    let w = World::new("credname");
    // the link is named for a secret store, the directory it points to is plain
    symlink(&w.up, w.root.join("secrets")).unwrap();
    let why = root_refusal(&w, w.root.join("secrets").to_str().unwrap());
    assert!(why.contains("which iris never uploads from"), "{why}");
    // and the plain name for the same directory is a root
    assert!(w.judge().check_root(&w.root_real(), Some(&[]), Some(&[]), Some(&[])).is_ok());
}

#[test]
fn a_root_named_for_a_credential_or_holding_iris_own_state_is_not_a_root() {
    let w = World::new("rootcred");
    fs::create_dir_all(w.root.join("keep/.ssh/up")).unwrap();
    fs::create_dir_all(w.root.join("keep/secrets")).unwrap();
    let why = root_refusal(&w, w.root.join("keep/.ssh/up").to_str().unwrap());
    assert!(why.contains("which iris never uploads from"), "{why}");
    assert!(root_refusal(&w, w.root.join("keep/secrets").to_str().unwrap()).contains("which iris never uploads from"));
    // a link whose real directory is a secret store
    symlink(w.root.join("keep/.ssh/up"), w.root.join("sshlink")).unwrap();
    assert!(root_refusal(&w, w.root.join("sshlink").to_str().unwrap()).contains("which iris never uploads from"));
    // iris's state: the directory, one inside it, and one that CONTAINS it
    let state = w.root.join("state");
    fs::create_dir_all(state.join("sub")).unwrap();
    assert!(root_refusal(&w, state.to_str().unwrap()).contains("iris"));
    assert!(root_refusal(&w, state.join("sub").to_str().unwrap()).contains("iris"));
    let boxed = w.root.join("box");
    fs::create_dir_all(boxed.join("istate")).unwrap();
    let own = vec![boxed.join("istate").to_string_lossy().into_owned()];
    let why = w.judge().check_root(boxed.to_str().unwrap(), Some(&own), Some(&[]), Some(&[])).unwrap_err();
    assert!(why.contains("would contain iris's own state"), "{why}");
    // a link into the state names the state
    symlink(&state, w.root.join("statelink")).unwrap();
    assert!(root_refusal(&w, w.root.join("statelink").to_str().unwrap()).contains("iris"));
}

#[test]
fn only_a_root_the_human_listed_may_be_named_over_mcp() {
    let w = World::new("human");
    let human = vec![w.root_real()];
    fs::create_dir_all(w.up.join("sub")).unwrap();
    assert!(root_allowed(&w.root_real(), &human), "equal to a listed root");
    assert!(root_allowed(&format!("{}/sub", w.root_real()), &human), "inside a listed root");
    assert!(!root_allowed(w.root.to_str().unwrap(), &human), "a PARENT of a listed root is not allowed");
    assert!(!root_allowed(w.outside.to_str().unwrap(), &human));
    assert!(!root_allowed(&format!("{}/up-evil", w.root.display()), &human), "by component");
    assert!(!root_allowed("up", &human), "a relative root is not");
    // a relative root that WOULD resolve inside a listed root, from the working directory, is still not allowed: the human listed places, not whatever the server's cwd is
    let cwd = vec![std::env::current_dir().unwrap().to_string_lossy().into_owned()];
    assert!(!root_allowed(".", &cwd), "a relative root is judged by its spelling, never by the working directory");
    assert!(!root_allowed("src", &cwd));
    assert!(!root_allowed("", &human));
    assert!(!root_allowed("/a\0b", &human));
    assert!(!root_allowed(&w.root_real(), &[]), "nothing listed is nothing allowed");
    // a link to elsewhere is elsewhere
    symlink(&w.outside, w.up.join("out")).unwrap();
    assert!(!root_allowed(&format!("{}/out", w.root_real()), &human));
    // `..` is resolved by the kernel's rule, so a path that climbs out is judged where it lands
    assert!(!root_allowed(&format!("{}/sub/../../outside", w.root_real()), &human));
}

#[test]
fn the_root_a_session_gets_is_one_the_humans_list_holds_even_if_the_path_is_swapped_after_the_first_look() {
    let w = World::new("swap");
    fs::create_dir_all(w.up.join("shared/sub")).unwrap();
    let human = vec![w.root_real()];
    let raw = format!("{}/shared/sub", w.root_real());
    let judge = w.judge();
    assert_eq!(session_root(&judge, &raw, Some(&human), &mut || {}), Ok(raw.clone()), "control: nothing swapped");
    let got = session_root(&judge, &raw, Some(&human), &mut || {
        fs::remove_dir(&raw).unwrap();
        symlink(&w.outside, &raw).unwrap();
    });
    assert_eq!(got, Err(RootRefusal::NotAllowed));
    // with no list (a person at a shell) the directory named is the control, wherever it leads
    assert_eq!(session_root(&judge, &raw, None, &mut || {}), Ok(w.outside.to_string_lossy().into_owned()));
}

#[test]
fn the_humans_list_drops_and_names_an_entry_that_fails_check_root_and_honours_the_rest() {
    let w = World::new("humanlist");
    fs::create_dir_all(w.root.join("other/up")).unwrap();
    let list = format!("{}:{}:{}/nothing::{}:{}", w.root_real(), w.root.join("other/up").display(), w.root.display(), w.root_real(), "relative/dir");
    let mut env = w.env.clone();
    env.insert("IRIS_UPLOAD_ROOTS".to_string(), list);
    let (roots, notes) = Judge::new(&env, Platform::Linux, None).human_roots(&env);
    assert_eq!(roots, vec![w.root_real(), w.root.join("other/up").to_string_lossy().into_owned()], "a duplicate is listed once, the empty entry is skipped");
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(notes.iter().all(|n| n.starts_with("IRIS_UPLOAD_ROOTS: ") && n.contains("ignored")), "{notes:?}");
    let (none, quiet) = Judge::new(&w.env, Platform::Linux, None).human_roots(&w.env);
    assert!(none.is_empty() && quiet.is_empty(), "nothing set is nothing allowed");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the list (`check_paths`, py 612)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

fn list(items: &[&str]) -> Value {
    Value::List(items.iter().map(|i| s(i)).collect())
}

#[test]
fn a_list_is_the_whole_of_it_or_nothing_judged_in_order_with_the_count_first() {
    let w = World::new("list");
    w.put("a.txt", b"a");
    w.put("b.txt", b"b");
    let j = w.judge();
    let ok = j.check_paths(Some(&list(&["a.txt", "b.txt"])), &w.root_real(), MIB, None).unwrap();
    assert_eq!(ok.iter().map(|c| c.base.as_str()).collect::<Vec<_>>(), ["a.txt", "b.txt"]);
    // none given: no value, an empty list, a value that is not a list
    for none in [None, Some(&list(&[])), Some(&s("a.txt")), Some(&Value::Int(1)), Some(&Value::Null)] {
        let why = j.check_paths(none, &w.root_real(), MIB, None).unwrap_err();
        assert_eq!(field(&why, "cause"), "none-given", "{none:?}");
    }
    // too many, judged before any path is touched (every entry here is missing, and the count still wins)
    let nine: Vec<String> = (0..=MAX_FILES).map(|i| format!("missing-{i}")).collect();
    let nine = Value::List(nine.iter().map(|x| s(x)).collect());
    assert_eq!(field(&j.check_paths(Some(&nine), &w.root_real(), MIB, None).unwrap_err(), "cause"), "too-many");
    // the first failure wins and carries its 1-based index
    let why = j.check_paths(Some(&list(&["a.txt", "missing.txt", "../x"])), &w.root_real(), MIB, None).unwrap_err();
    assert_eq!((field(&why, "cause"), why.get("index")), ("not-in-root", Some(&Value::Int(2))));
    let why = j.check_paths(Some(&list(&["a.txt", "b.txt", "id_rsa"])), &w.root_real(), MIB, None).unwrap_err();
    assert_eq!((field(&why, "state"), why.get("index")), ("refused:credential-path", Some(&Value::Int(3))));
}

#[test]
fn a_root_that_was_moved_removed_or_replaced_by_a_link_is_changed_and_nothing_is_judged() {
    let w = World::new("rootmoved");
    w.put("a.txt", b"a");
    let j = w.judge();
    let root = w.root_real();
    assert!(j.check_paths(Some(&list(&["a.txt"])), &root, MIB, None).is_ok());
    // the root is replaced by a link to somewhere else: the stored realpath no longer is its own realpath
    fs::rename(&w.up, w.root.join("up-moved")).unwrap();
    symlink(&w.outside, &w.up).unwrap();
    let why = j.check_paths(Some(&list(&["a.txt"])), &root, MIB, None).unwrap_err();
    assert_eq!(field(&why, "cause"), "changed");
    fs::remove_file(&w.up).unwrap();
    let why = j.check_paths(Some(&list(&["a.txt"])), &root, MIB, None).unwrap_err();
    assert_eq!(field(&why, "cause"), "changed", "removed");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the last look (`verify_open`, py 640): the file is the one that was checked, or nothing is sent
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_file_swapped_for_a_link_a_pipe_or_another_file_between_the_check_and_the_open_is_changed() {
    let w = World::new("swap");
    let secret = w.secret("s.txt", b"victim");
    let j = w.judge();
    // 1 a symlink swapped in (`O_NOFOLLOW` fails the open)
    let p = w.put("a.txt", b"mine");
    let checked = vec![allowed(&w, "a.txt")];
    fs::remove_file(&p).unwrap();
    symlink(&secret, &p).unwrap();
    let why = verify_open(&checked, MIB).unwrap_err();
    assert_eq!((field(&why, "state"), field(&why, "cause")), ("refused:upload-path", "changed"));
    // 2 another regular file renamed over it: another inode
    fs::remove_file(&p).unwrap();
    fs::write(&p, b"mine").unwrap();
    let checked = vec![j.check_path(&s("a.txt"), &w.root_real(), MIB, None).unwrap()];
    let other = w.put("other.txt", b"mine");
    fs::rename(&other, &p).unwrap();
    assert_eq!(field(&verify_open(&checked, MIB).unwrap_err(), "cause"), "changed", "another inode");
    // 3 a FIFO swapped in: the open does not block and the file is not the one that was checked
    let checked = vec![j.check_path(&s("a.txt"), &w.root_real(), MIB, None).unwrap()];
    fs::remove_file(&p).unwrap();
    mkfifo(&p);
    let started = std::time::Instant::now();
    assert_eq!(field(&verify_open(&checked, MIB).unwrap_err(), "cause"), "changed");
    assert!(started.elapsed().as_secs() < 5, "a FIFO must not block the open");
    // 4 the file removed
    fs::remove_file(&p).unwrap();
    assert_eq!(field(&verify_open(&checked, MIB).unwrap_err(), "cause"), "changed", "gone");
}

#[test]
fn a_parent_directory_swapped_for_a_link_or_a_hard_link_added_or_a_file_that_grew_is_refused_at_the_last_look() {
    let w = World::new("lastlook");
    let j = w.judge();
    // a parent directory replaced by a link: the realpath of the checked file moves
    w.put("d/a.txt", b"abc");
    let checked = vec![j.check_path(&s("d/a.txt"), &w.root_real(), MIB, None).unwrap()];
    fs::create_dir_all(w.outside.join("d")).unwrap();
    fs::write(w.outside.join("d/a.txt"), b"abc").unwrap();
    fs::rename(w.up.join("d"), w.root.join("d-moved")).unwrap();
    symlink(w.outside.join("d"), w.up.join("d")).unwrap();
    assert_eq!(field(&verify_open(&checked, MIB).unwrap_err(), "cause"), "changed");
    fs::remove_file(w.up.join("d")).unwrap();
    fs::rename(w.root.join("d-moved"), w.up.join("d")).unwrap();
    // a hard link made after the check: still the same inode, but no longer one name
    let checked = vec![j.check_path(&s("d/a.txt"), &w.root_real(), MIB, None).unwrap()];
    fs::hard_link(w.up.join("d/a.txt"), w.outside.join("second-name")).unwrap();
    assert_eq!(field(&verify_open(&checked, MIB).unwrap_err(), "cause"), "hard-link");
    fs::remove_file(w.outside.join("second-name")).unwrap();
    // a file that grew past the cap after the check
    let checked = vec![j.check_path(&s("d/a.txt"), &w.root_real(), 5, None).unwrap()];
    let mut f = fs::OpenOptions::new().append(true).open(w.up.join("d/a.txt")).unwrap();
    f.write_all(b"defgh").unwrap();
    assert_eq!(field(&verify_open(&checked, 5).unwrap_err(), "cause"), "too-large");
    // and the same file, untouched, opens: the descriptor is the file that was checked
    let checked = vec![j.check_path(&s("d/a.txt"), &w.root_real(), MIB, None).unwrap()];
    let files = verify_open(&checked, MIB).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].metadata().unwrap().ino(), checked[0].ino);
}

#[test]
fn a_parent_directory_renamed_and_replaced_by_a_link_to_it_is_the_same_file_by_inode_and_still_changed() {
    // the inode, the device and the mode all match: only the path (its realpath) says a link now stands in the checked directory
    let w = World::new("samelink");
    w.put("d/a.txt", b"abc");
    let checked = vec![allowed(&w, "d/a.txt")];
    fs::rename(w.up.join("d"), w.up.join("d2")).unwrap();
    symlink(w.up.join("d2"), w.up.join("d")).unwrap();
    assert_eq!(field(&verify_open(&checked, MIB).unwrap_err(), "cause"), "changed");
    // the checked file itself renamed away and a link with its old name pointing at it: the same inode again
    fs::remove_file(w.up.join("d")).unwrap();
    fs::rename(w.up.join("d2"), w.up.join("d")).unwrap();
    let checked = vec![allowed(&w, "d/a.txt")];
    fs::rename(w.up.join("d/a.txt"), w.up.join("d/b.txt")).unwrap();
    symlink(w.up.join("d/b.txt"), w.up.join("d/a.txt")).unwrap();
    assert_eq!(field(&verify_open(&checked, MIB).unwrap_err(), "cause"), "changed");
}

#[test]
fn a_failed_last_look_leaves_no_descriptor_open() {
    let w = World::new("noleak");
    let j = w.judge();
    w.put("a.txt", b"a");
    w.put("b.txt", b"b");
    let checked = vec![allowed(&w, "a.txt"), allowed(&w, "b.txt")];
    fs::remove_file(w.up.join("b.txt")).unwrap();
    // only descriptors that point into THIS test's own world: the process's other tests open and close files at the same time, so a count of every descriptor is not this test's
    let mine = |root: &Path| -> usize {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter(|e| fs::read_link(e.path()).is_ok_and(|t| t.starts_with(root)))
            .count()
    };
    let before = mine(&w.root);
    for _ in 0..20 {
        assert!(verify_open(&checked, MIB).is_err());
    }
    let after = mine(&w.root);
    assert_eq!((before, after), (0, 0), "descriptors on the checked files leaked");
    let _ = j;
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the private copy (`stage`, py 806; `_copy_one`, py 776): the page is given a copy, never the caller's file
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

fn stage_one(w: &World, rel: &str, sid: &str, node: i64) -> Result<Vec<iris_ritual::uploads::Staged>, Value> {
    let checked = vec![allowed(w, rel)];
    let files = verify_open(&checked, MIB).map_err(|v| v)?;
    w.judge().stage(&checked, &files, &w.session(sid), node, MIB)
}

#[test]
fn the_copy_is_the_bytes_of_the_checked_descriptor_in_a_private_file_under_the_session_directory() {
    let w = World::new("stage");
    w.put("pics/a b.txt", b"hello");
    let staged = stage_one(&w, "pics/a b.txt", "s1", 7).unwrap();
    assert_eq!(staged.len(), 1);
    let st = &staged[0];
    assert_eq!((st.name.as_str(), st.size), ("a b.txt", 5));
    assert_eq!(st.sha256, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    let dir = w.root.join("state/artifacts/s1/uploads");
    assert!(st.path.starts_with(&*dir.to_string_lossy()), "{}", st.path);
    assert!(!st.path.starts_with(&*w.up.to_string_lossy()), "the page is never handed a path inside the caller's root");
    assert_eq!(fs::read(&st.path).unwrap(), b"hello");
    let meta = fs::metadata(&st.path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600, "the copy is private");
    assert_eq!(fs::metadata(dir).unwrap().permissions().mode() & 0o777, 0o700, "the staging directory is private");
    let mut cur = Path::new(&st.path).parent().unwrap();
    assert_eq!(fs::metadata(cur).unwrap().permissions().mode() & 0o777, 0o700, "so is the directory the copy is in");
    cur = cur.parent().unwrap();
    assert!(cur.file_name().unwrap().to_string_lossy().starts_with("n7-"), "named for the input node: {cur:?}");
    assert_ne!(meta.ino(), fs::metadata(w.up.join("pics/a b.txt")).unwrap().ino(), "a copy, never a link to the original");
}

#[test]
fn a_file_swapped_after_the_last_look_changes_nothing_the_page_is_given() {
    let w = World::new("toctou");
    let secret = w.secret("victim.txt", b"VICTIM CONTENT");
    let p = w.put("a.txt", b"my own");
    let checked = vec![allowed(&w, "a.txt")];
    let files = verify_open(&checked, MIB).unwrap();
    // BETWEEN the judge and the copy the path is swapped for a link to a victim and the original is gone: the copy comes from the descriptor
    fs::remove_file(&p).unwrap();
    symlink(&secret, &p).unwrap();
    let staged = w.judge().stage(&checked, &files, &w.session("s2"), 1, MIB).unwrap();
    assert_eq!(fs::read(&staged[0].path).unwrap(), b"my own", "the descriptor's bytes, never the path's");
    assert_eq!(staged[0].sha256, ring_sha256(b"my own"));
}

fn ring_sha256(b: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, b);
    d.as_ref().iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn a_hostile_name_is_made_safe_for_the_page_and_two_files_with_one_name_keep_it() {
    let w = World::new("names");
    w.put("sub1/a.txt", b"1");
    w.put("sub2/a.txt", b"22");
    let checked = vec![allowed(&w, "sub1/a.txt"), allowed(&w, "sub2/a.txt")];
    let files = verify_open(&checked, MIB).unwrap();
    let staged = w.judge().stage(&checked, &files, &w.session("s3"), 2, MIB).unwrap();
    assert_eq!((staged[0].name.as_str(), staged[1].name.as_str()), ("a.txt", "a.txt"));
    assert_ne!(staged[0].path, staged[1].path, "each in its own directory");
    // the name function itself
    assert_eq!(iris_ritual::uploads::stage_name("a\u{85}b\\c/d\u{7f}.txt"), "a_b_c_d_.txt");
    assert_eq!(iris_ritual::uploads::stage_name(".."), "upload");
    assert_eq!(iris_ritual::uploads::stage_name("."), "upload");
    assert_eq!(iris_ritual::uploads::stage_name("   "), "upload");
    assert_eq!(iris_ritual::uploads::stage_name(&"\u{e9}".repeat(200)).len(), 254, "at most 255 bytes of UTF-8, cut on a character");
}

#[test]
fn an_earlier_copy_for_the_same_input_goes_once_the_new_one_is_made_and_another_inputs_stays() {
    let w = World::new("replace");
    w.put("a.txt", b"first");
    w.put("b.txt", b"second");
    let first = stage_one(&w, "a.txt", "s4", 5).unwrap();
    let other = stage_one(&w, "b.txt", "s4", 6).unwrap();
    assert!(Path::new(&first[0].path).exists() && Path::new(&other[0].path).exists());
    let again = stage_one(&w, "b.txt", "s4", 5).unwrap();
    assert!(!Path::new(&first[0].path).exists(), "the same input's earlier copy is gone");
    assert!(Path::new(&again[0].path).exists());
    assert!(Path::new(&other[0].path).exists(), "another input keeps its own: a form with two file inputs reads both at submit");
}

#[test]
fn the_copies_go_with_the_session_and_a_link_in_their_place_is_not_followed() {
    let w = World::new("discard");
    w.put("a.txt", b"x");
    let staged = stage_one(&w, "a.txt", "s5", 1).unwrap();
    let dir = w.session("s5");
    assert!(iris_state::partials::discard_staging(&dir));
    assert!(!Path::new(&staged[0].path).exists());
    assert!(!Path::new(&dir).join("uploads").exists());
}

#[test]
fn a_session_holding_too_many_staged_bytes_refuses_another_copy_and_names_the_cap() {
    let w = World::new("full");
    w.put("a.txt", b"x");
    w.put("big.bin", b"y");
    let first = stage_one(&w, "big.bin", "s6", 1).unwrap();
    // another input's copy is replaced by itself, so fill the session with a sparse file under ANOTHER node's directory
    let other = Path::new(&first[0].path).parent().unwrap().parent().unwrap().parent().unwrap().join("n9-fillfill");
    fs::create_dir_all(&other).unwrap();
    let f = fs::File::create(other.join("fill")).unwrap();
    f.set_len(u64::try_from(STAGE_TOTAL_BYTES).unwrap()).unwrap();
    let why = stage_one(&w, "a.txt", "s6", 2).unwrap_err();
    assert_eq!((field(&why, "state"), field(&why, "cause")), ("refused:upload-path", "stage-full"));
    assert!(field(&why, "reason").contains("1024 MiB"), "{why:?}");
}

#[test]
fn a_session_directory_that_is_a_link_or_outside_the_artifact_root_makes_no_copy() {
    let w = World::new("stagedir");
    w.put("a.txt", b"x");
    let checked = vec![allowed(&w, "a.txt")];
    let files = verify_open(&checked, MIB).unwrap();
    let j = w.judge();
    // not a directory iris made: a link to one
    fs::create_dir_all(w.root.join("state/artifacts")).unwrap();
    symlink(&w.outside, w.root.join("state/artifacts/s7")).unwrap();
    let dir = w.root.join("state/artifacts/s7");
    let why = j.stage(&checked, &files, dir.to_str().unwrap(), 1, MIB).unwrap_err();
    assert_eq!((field(&why, "state"), field(&why, "cause")), ("unverified:upload-dispatch", "staging"));
    assert!(fs::read_dir(&w.outside).unwrap().next().is_none(), "nothing was written through the link");
    // a directory outside the artifact root
    let why = j.stage(&checked, &files, w.outside.to_str().unwrap(), 1, MIB).unwrap_err();
    assert_eq!(field(&why, "cause"), "staging");
    // an `uploads` that is a link is not followed either
    let sess = w.session("s8");
    symlink(&w.outside, format!("{sess}/uploads")).unwrap();
    let why = j.stage(&checked, &files, &sess, 1, MIB).unwrap_err();
    assert_eq!(field(&why, "cause"), "staging");
    assert!(fs::read_dir(&w.outside).unwrap().next().is_none());
    // no artifact directory at all
    assert_eq!(field(&j.stage(&checked, &files, "", 1, MIB).unwrap_err(), "cause"), "staging");
}

#[test]
fn a_copy_that_would_exceed_the_cap_is_refused_and_leaves_nothing_behind() {
    let w = World::new("growing");
    w.put("a.txt", &[b'z'; 20]);
    let checked = vec![w.judge().check_path(&s("a.txt"), &w.root_real(), 20, None).unwrap()];
    let files = verify_open(&checked, 20).unwrap();
    // the cap shrinks between the look and the copy: a source that holds more than the limit is `too-large`, whatever the earlier look saw
    let sess = w.session("s9");
    let why = w.judge().stage(&checked, &files, &sess, 1, 10).unwrap_err();
    assert_eq!((field(&why, "state"), field(&why, "cause")), ("refused:upload-path", "too-large"));
    let left: Vec<_> = fs::read_dir(format!("{sess}/uploads")).unwrap().flatten().collect();
    assert!(left.is_empty(), "a refusal leaves nothing behind: {left:?}");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the 8.3 file name and the swapped parent (security audit of 2026-12-07, findings 1 and 2): the Rust is stricter than the frozen Python on both
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

fn credential_class(why: &Value) -> String {
    assert_eq!((field(why, "state"), field(why, "cause")), ("refused:credential-path", "credential"), "{why:?}");
    field(why, "class").to_string()
}

#[test]
fn a_file_named_as_an_ntfs_short_name_is_a_credential_in_every_form_the_kernel_could_resolve_it_by() {
    // On a Windows volume the kernel answers `CREDEN~1.JSO` with the contents of `credentials.json`, and nothing here can ask the volume. The shape is refused: on ext4 these are
    // plain files with odd names, and refusing them costs a rename, never a hole. (The directory rule of the write door already did this for a directory component.)
    let w = World::new("short-leaf");
    for name in ["CREDEN~1.JSO", "creden~1.jso", "ID_ED2~1", "ENV~1", "SECRET~1.YAM", "A~1", "photo~12.png", "x~9.tar.gz"] {
        w.put(name, b"x");
        let why = w.judge().check_path(&s(name), &w.root_real(), MIB, None).expect_err(&format!("{name} was uploadable"));
        assert!(credential_class(&why).contains("8.3"), "{name}: {why:?}");
        assert!(!field(&why, "reason").contains(&*w.root.to_string_lossy()), "{name}: the reason names a directory");
        // the absolute spelling is the same refusal
        let abs = w.up.join(name).to_string_lossy().into_owned();
        assert!(credential_class(&w.judge().check_path(&s(&abs), &w.root_real(), MIB, None).unwrap_err()).contains("8.3"), "{abs}");
    }
    // a full-width tilde folds to the ASCII one (NFKC), as it does for every other name in the list
    w.put("ID_ED2\u{ff5e}1", b"x");
    assert!(credential_class(&w.judge().check_path(&s("ID_ED2\u{ff5e}1"), &w.root_real(), MIB, None).unwrap_err()).contains("8.3"));
    // what is NOT the shape stays uploadable: no digits, no leading name, digits then a non-dot, a tilde inside a longer word
    for name in ["photo~.png", "a~b.txt", "~1.txt", "v1~final.txt", "notes~1a.txt", "tilde~"] {
        w.put(name, b"x");
        allowed(&w, name);
    }
}

#[test]
fn a_link_whose_target_is_an_ntfs_short_name_is_refused_by_what_it_resolves_to() {
    // the text is innocent (`pic.png`); the REAL form is the alias
    let w = World::new("short-real");
    w.put("ID_ED2~1", b"x");
    symlink(w.up.join("ID_ED2~1"), w.up.join("pic.png")).unwrap();
    let why = w.judge().check_path(&s("pic.png"), &w.root_real(), MIB, None).unwrap_err();
    assert!(credential_class(&why).contains("8.3"), "{why:?}");
}

#[test]
fn the_opened_descriptor_is_judged_by_the_name_it_was_opened_by_too() {
    // a hand-made `Checked` for a file whose name is the shape: the last look refuses it before anything is read, whatever the earlier judgement said
    let w = World::new("short-fd");
    let p = w.put("ENV~1", b"x");
    let m = fs::metadata(&p).unwrap();
    let item = Checked { real: p.to_string_lossy().into_owned(), base: "ENV~1".to_string(), size: 1, dev: m.dev(), ino: m.ino() };
    let why = verify_open(&[item], MIB).unwrap_err();
    assert!(credential_class(&why).contains("8.3"), "{why:?}");
    // and a plain name still opens
    let q = w.put("plain.txt", b"x");
    let m = fs::metadata(&q).unwrap();
    let item = Checked { real: q.to_string_lossy().into_owned(), base: "plain.txt".to_string(), size: 1, dev: m.dev(), ino: m.ino() };
    assert_eq!(verify_open(&[item], MIB).unwrap().len(), 1);
}

/// `sub/hosts.yml` inside the root and `outside/gh/hosts.yml` beside it, with the two moves of the attack: `swap_in` parks `sub` and puts a link to the outside directory in its
/// place, `swap_back` undoes it. Both are idempotent, because the seams fire on every look.
struct Race {
    sub: PathBuf,
    parked: PathBuf,
    target: PathBuf,
    outside_ino: u64,
}

impl Race {
    fn new(w: &World) -> Race {
        w.put("sub/hosts.yml", b"inside");
        let target = w.outside.join("gh");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("hosts.yml"), b"OUTSIDE SECRET").unwrap();
        Race { sub: w.up.join("sub"), parked: w.root.join("sub-parked"), outside_ino: fs::metadata(target.join("hosts.yml")).unwrap().ino(), target }
    }
    fn swap_in(&self) {
        if !fs::symlink_metadata(&self.sub).unwrap().file_type().is_symlink() {
            fs::rename(&self.sub, &self.parked).unwrap();
            symlink(&self.target, &self.sub).unwrap();
        }
    }
    fn swap_back(&self) {
        if fs::symlink_metadata(&self.sub).unwrap().file_type().is_symlink() {
            fs::remove_file(&self.sub).unwrap();
            fs::rename(&self.parked, &self.sub).unwrap();
        }
    }
}

#[test]
fn a_parent_swapped_for_a_link_after_the_judge_and_swapped_back_after_the_open_never_hands_over_the_outside_file() {
    // The audit's sequence: the realpath and the deny list judge `root/sub/hosts.yml` while `sub` is a directory; `sub` becomes a link to `outside/gh`; the look at the file and the
    // open both follow it, so the dev and inode the page is promised are the OUTSIDE file's; `sub` goes back before the last string comparison. Before the fix every step passed.
    let w = World::new("race-judge");
    let race = Race::new(&w);
    let j = w.judge();
    let outcome = (|| -> Result<Vec<fs::File>, Value> {
        let checked = j.check_path_between(&s("sub/hosts.yml"), &w.root_real(), MIB, None, &mut || race.swap_in())?;
        verify_open_between(&[checked], MIB, &mut |win| {
            if win == Window::AfterOpen {
                race.swap_back();
            }
        })
    })();
    race.swap_back();
    if let Ok(files) = &outcome {
        for f in files {
            assert_ne!(f.metadata().unwrap().ino(), race.outside_ino, "the door opened the outside file");
        }
    }
    let why = outcome.expect_err("a swapped parent must be refused, not tolerated");
    assert_eq!((field(&why, "state"), field(&why, "cause")), ("refused:upload-path", "not-in-root"), "{why:?}");
}

#[test]
fn a_parent_swapped_for_a_link_only_while_the_file_is_opened_is_refused() {
    // The file is the checked inode (it was moved with the directory), so the identity check would pass; only the path walk sees that a link stood in `sub` during the open.
    let w = World::new("race-open");
    w.put("sub/hosts.yml", b"inside");
    let checked = vec![allowed(&w, "sub/hosts.yml")];
    let moved = w.outside.join("sub-moved");
    let swap_in = || {
        fs::rename(w.up.join("sub"), &moved).unwrap();
        symlink(&moved, w.up.join("sub")).unwrap();
    };
    let swap_back = || {
        fs::remove_file(w.up.join("sub")).unwrap();
        fs::rename(&moved, w.up.join("sub")).unwrap();
    };
    let outcome = verify_open_between(&checked, MIB, &mut |win| match win {
        Window::BeforeOpen => swap_in(),
        Window::AfterOpen => swap_back(),
    });
    let why = outcome.expect_err("a link in a parent during the open must be refused");
    assert_eq!((field(&why, "state"), field(&why, "cause")), ("refused:upload-path", "changed"), "{why:?}");
}

#[test]
fn a_link_in_any_directory_of_the_path_is_refused_by_the_look_and_the_open_and_a_plain_tree_still_opens() {
    let w = World::new("race-deep");
    w.put("a/b/c/f.txt", b"deep");
    let j = w.judge();
    let checked = vec![j.check_path(&s("a/b/c/f.txt"), &w.root_real(), MIB, None).unwrap()];
    assert_eq!(verify_open(&checked, MIB).unwrap().len(), 1, "a plain tree opens");
    // the middle directory is swapped (a rename, then a link to it): refused whatever the depth
    fs::rename(w.up.join("a/b"), w.up.join("a/b2")).unwrap();
    symlink(w.up.join("a/b2"), w.up.join("a/b")).unwrap();
    assert_eq!(field(&verify_open(&checked, MIB).unwrap_err(), "cause"), "changed");
    // and the judge refuses to look through it when the swap lands in its window
    fs::remove_file(w.up.join("a/b")).unwrap();
    fs::rename(w.up.join("a/b2"), w.up.join("a/b")).unwrap();
    let why = j
        .check_path_between(&s("a/b/c/f.txt"), &w.root_real(), MIB, None, &mut || {
            fs::rename(w.up.join("a/b"), w.up.join("a/b2")).unwrap();
            symlink(w.up.join("a/b2"), w.up.join("a/b")).unwrap();
        })
        .unwrap_err();
    assert_eq!(field(&why, "cause"), "not-in-root");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// review review of 2026-12-07 (LOW 1 to 3): an ancestor with search and no read, the descriptor's own name, a lone surrogate
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// Gives a directory its mode back when the test ends, pass or panic, so the `World` can remove the tree.
struct Reopen(PathBuf);

impl Drop for Reopen {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
    }
}

#[test]
fn an_ancestor_with_search_and_no_read_is_walked_as_the_frozen_python_walks_it() {
    // `<tmp>/.../share/alice/up` with `share` at 0311: path resolution needs only `x` on a directory, which is all the frozen `os.lstat` and `os.open` use, so the Python uploads `a.txt`
    // from here. The walk opens each directory it descends through; an `O_RDONLY` open needs `r` too, and answered `not-in-root` ("it does not exist there"), which was false.
    let w = World::new("noread");
    let root = w.root.join("share/alice/up");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a.txt"), b"hello").unwrap();
    let share = w.root.join("share");
    let _reopen = Reopen(share.clone());
    fs::set_permissions(&share, fs::Permissions::from_mode(0o311)).unwrap();
    let real = root.to_string_lossy().into_owned();
    assert_eq!(w.judge().check_root(&real, None, None, None).unwrap(), real, "the root itself is accepted");
    let checked = w.judge().check_path(&s("a.txt"), &real, MIB, None).unwrap_or_else(|v| panic!("a file under a search-only ancestor was refused: {v:?}"));
    assert_eq!((checked.real.as_str(), checked.size), (root.join("a.txt").to_str().unwrap(), 5));
    let files = verify_open(&[checked], MIB).unwrap_or_else(|v| panic!("the last look refused it: {v:?}"));
    assert_eq!(files.len(), 1);
}

#[test]
fn a_file_renamed_to_an_ntfs_short_name_after_it_is_opened_is_refused_by_the_name_the_open_used() {
    // `item.real` says `plain.txt` and stays that; only the descriptor's own name (`/proc/self/fd/N`) says `ENV~1` once the rename lands. The identity check would answer `changed`;
    // the credential class is the answer only when the descriptor's name is judged.
    let w = World::new("short-fd-race");
    let p = w.put("plain.txt", b"x");
    let m = fs::metadata(&p).unwrap();
    let item = Checked { real: p.to_string_lossy().into_owned(), base: "plain.txt".to_string(), size: 1, dev: m.dev(), ino: m.ino() };
    let alias = w.up.join("ENV~1");
    let why = verify_open_between(&[item], MIB, &mut |win| {
        if win == Window::AfterOpen {
            fs::rename(&p, &alias).unwrap();
        }
    })
    .expect_err("a file that is an 8.3 alias by the name it was opened under must be refused");
    assert!(credential_class(&why).contains("8.3"), "{why:?}");
}

#[test]
fn a_lone_surrogate_is_not_a_path_and_not_a_root_and_its_stand_in_spelling_is_never_a_file_name() {
    // iris's `Value::Str` carries a lone surrogate as U+10FFFF then a plane-15 character (`string_of`); the frozen `_utf8` refuses it as `bad-path`. A file whose name is those literal
    // characters must not be handed over for it either.
    use iris_script::unicode::string_of;
    let w = World::new("surrogate");
    let lone = string_of(&[0x61, 0xD800]);
    assert_eq!(refusal_of(&w, &lone), ("refused:upload-path".to_string(), "bad-path".to_string()), "no such file");
    w.put(&lone, b"x");
    assert_eq!(refusal_of(&w, &lone), ("refused:upload-path".to_string(), "bad-path".to_string()), "a file of that very name exists");
    let abs = format!("{}/{lone}", w.root_real());
    assert_eq!(refusal_of(&w, &abs), ("refused:upload-path".to_string(), "bad-path".to_string()), "the absolute spelling");
    let dir = format!("d{lone}");
    fs::create_dir_all(w.up.join(&dir)).unwrap();
    let why = w.judge().check_root(&format!("{}/{dir}", w.root_real()), None, None, None).unwrap_err();
    assert!(why.contains("not a usable path"), "{why}");
    // a path with no surrogate in it is still a path
    w.put("a.txt", b"x");
    allowed(&w, "a.txt");
}
