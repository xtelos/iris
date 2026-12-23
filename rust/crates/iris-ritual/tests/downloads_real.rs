//! P8-37: downloads against the real `chrome-headless-shell` (T-10, T-17, C-25): DENIED BY DEFAULT, and the opt-in save with every rule that keeps a page's file inside the directory iris
//! owns. The page names its download (`Content-Disposition`), so what lands on disk is judged by what Chrome really reported, never by a stand-in.
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::*;
use iris_cdp::codec::dict;
use iris_cdp::{Browser, Deadline, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::downloads::{self, sanitize_name};
use iris_ritual::downloads_fs::ensure_downloads_dir;
use iris_state::outpath::Door;
use iris_verdict::Value;

const MIB: i64 = 1 << 20;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

fn unhex(h: &str) -> String {
    let bytes: Vec<u8> = (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect();
    String::from_utf8(bytes).unwrap()
}

fn pct(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

/// The page that names its downloads: `/n/<hex of the file name>` answers `attachment` with that name (RFC 5987, so any byte is carried), `/big/<hex>` a 3 MiB body, `/mid/<hex>`
/// a 1,000,000-byte one, `/slow/<hex>` a 64 KiB one whose second half arrives 2.5 s after its first (so it is still in progress while a step waits). The body is the name, so two downloads never share a hash by accident.
fn site() -> Fixture {
    Fixture::start(|seen, _| {
        let path = seen.path.as_str();
        let (kind, h) = path.strip_prefix('/').and_then(|p| p.split_once('/')).unwrap_or(("", ""));
        let attach = |name: &str, body: Vec<u8>| Reply {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "application/octet-stream".into()),
                ("Content-Disposition".into(), format!("attachment; filename*=UTF-8''{}", pct(name))),
            ],
            body,
        };
        match kind {
            "n" => attach(&unhex(h), format!("body of {}", unhex(h)).into_bytes()),
            "big" => attach(&unhex(h), vec![b'x'; usize::try_from(3 * MIB).unwrap()]),
            "mid" => attach(&unhex(h), vec![b'y'; 1_000_000]),
            "slow" => {
                let mut r = attach(&unhex(h), vec![b'z'; 64 * 1024]);
                r.headers.push(("X-Fixture-Trickle-Ms".into(), "2500".into()));
                r
            }
            _ => Reply::html("<!doctype html><title>dl</title><body><p>downloads</p></body>"),
        }
    })
}

struct Rig {
    browser: Browser,
    page: Page,
    private: Private,
    _site: Fixture,
    session: String,
    _profile: ProfileDir,
}

struct Caps {
    cap: i64,
    total: Option<i64>,
    files: Option<usize>,
}

impl Rig {
    /// A browser on the page, and (with `caps`) a session that opted into saving.
    fn new(name: &str, caps: Option<Caps>) -> Rig {
        let private = Private::new(name);
        let session = private.root.join("artifacts/s1");
        fs::create_dir_all(&session).unwrap();
        fs::set_permissions(&session, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let session = session.to_string_lossy().into_owned();
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let opts = LaunchOptions::new(chrome(), profile.path());
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        {
            let mut st = browser.emulated();
            st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
            st.dpr = Some(1.0);
        }
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        let site = site();
        browser.navigate(&page, &site.url("/"), within(20)).expect("navigate");
        browser.evidence_arm();
        let rig = Rig { browser, page, private, _site: site, session, _profile: profile };
        if let Some(c) = caps {
            let dir = ensure_downloads_dir(&rig.door(), &rig.session).expect("the downloads directory");
            assert!(rig.browser.allow_downloads(&rig.session, &dir, c.cap, c.total, c.files, within(10)), "Chrome took allowAndName");
        }
        rig
    }

    fn door(&self) -> Door<'_> {
        Door::new(&self.private.env)
    }

    fn dl_dir(&self) -> String {
        format!("{}/downloads", self.session)
    }

    /// Click a link to `/<kind>/<hex of name>` and finish the step the way `RealHooks` does: `begin`, the dispatch, `finish`.
    fn download(&self, kind: &str, name: &str) -> Value {
        let door = self.door();
        let mark = downloads::begin(&self.browser, &door, &[]);
        let js = format!("(function(){{var a=document.createElement('a');a.href='/{kind}/{}';a.download='';document.body.appendChild(a);a.click();a.remove();return 1}})()", hex(name));
        self.browser.page_world_evaluate(&self.page.session, &js, within(10)).expect("the click");
        self.started(mark);
        let res = dict(vec![("state", Value::Str("acted".into())), ("reason", Value::Str("clicked the link".into()))]);
        downloads::finish(&self.browser, &door, &[], mark, res)
    }

    /// A step whose click starts the slow download `first`, and whose PAGE starts a second one (`second`) 700 ms later, inside the step's wait for the first. The step is finished the way
    /// `RealHooks` does, so `finish` reads the tracker once the first download began and the second has not.
    fn download_then_a_page_timer_starts_another(&self, first: &str, second: &str) -> Value {
        let door = self.door();
        let mark = downloads::begin(&self.browser, &door, &[]);
        let js = format!(
            "(function(){{var a=document.createElement('a');a.href='/slow/{}';a.download='';document.body.appendChild(a);\
             setTimeout(function(){{var c=document.createElement('a');c.href='/n/{}';c.download='';document.body.appendChild(c);c.click();c.remove()}},700);\
             a.click();a.remove();return 1}})()",
            hex(first),
            hex(second)
        );
        self.browser.page_world_evaluate(&self.page.session, &js, within(10)).expect("the click");
        self.started(mark);
        let res = dict(vec![("state", Value::Str("acted".into())), ("reason", Value::Str("clicked the link".into()))]);
        downloads::finish(&self.browser, &door, &[], mark, res)
    }

    /// What the act's own settle gives the real flow: time for Chrome to say a download began. Waits for a row past `mark` (a refused one is a row too).
    fn started(&self, mark: Option<i64>) {
        let Some(mark) = mark else { return };
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < end && self.browser.downloads(|t| t.entries.iter().all(|r| r.seq <= mark)) {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Every regular file or link under the private root, relative to it.
    fn tree(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        walk(&self.private.root, &self.private.root, &mut out);
        out
    }
}

fn walk(root: &Path, at: &Path, out: &mut BTreeSet<String>) {
    for e in fs::read_dir(at).into_iter().flatten().flatten() {
        let p = e.path();
        let t = e.file_type().unwrap();
        if t.is_dir() {
            walk(root, &p, out);
        } else {
            out.insert(p.strip_prefix(root).unwrap().to_string_lossy().into_owned());
        }
    }
}

fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    let mut at = v;
    for k in path {
        at = at.get(k).unwrap_or_else(|| panic!("no {k} in {at:?}"));
    }
    at.as_str().unwrap_or_else(|| panic!("{path:?} is not text in {v:?}"))
}

fn sha(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn files_in(dir: &str) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

#[test]
fn a_download_is_denied_by_default_and_nothing_is_written_anywhere() {
    let _g = serial();
    let rig = Rig::new("dl-deny", None);
    let before = rig.tree();
    // A name no other test writes: its siblings save a real `report.txt` under `<temp>/iris-ritual-<name>-<pid>/artifacts/s1/downloads/`, which the scan of the
    // temp directory below reaches, and nextest runs each test as its own process, so a shared name made this test depend on who was running beside it.
    let name = format!("report-deny-{}-{}.txt", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the clock").as_nanos());
    let res = rig.download("n", &name);
    assert_eq!(s(&res, &["state"]), "acted");
    assert!(res.get("download").is_none(), "no tracker, so the step comes back as it was: {res:?}");
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(rig.tree(), before, "the session's tree did not change");
    assert!(!Path::new(&rig.dl_dir()).exists(), "no downloads directory was ever made");
    // Chrome wrote it nowhere else either: neither the profile, the temp directory nor the Downloads directory Chrome would use of its own accord (it inherits the
    // test's real HOME, `Spec::browser` is not `direct_exec`) holds a file by that name
    let home = std::env::var_os("HOME").map(PathBuf::from).expect("HOME is set");
    for dir in [rig._profile.path().to_path_buf(), std::env::temp_dir(), home.join("Downloads")] {
        assert!(!has_named(&dir, &name, 0), "{} holds {name}", dir.display());
    }
    assert!(rig.browser.downloads(|t| !t.on && t.entries.is_empty()), "the tracker stayed off and holds no row");
}

fn has_named(dir: &Path, name: &str, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let Ok(t) = e.file_type() else { continue };
        if e.file_name() == name {
            return true;
        }
        if t.is_dir() && !t.is_symlink() && has_named(&p, name, depth + 1) {
            return true;
        }
    }
    false
}

#[test]
fn the_opt_in_save_lands_in_the_directory_named_hashed_and_owner_only() {
    let _g = serial();
    let rig = Rig::new("dl-save", Some(Caps { cap: 25 * MIB, total: None, files: None }));
    let res = rig.download("n", "report.txt");
    assert_eq!(s(&res, &["download", "state"]), "completed", "{res:?}");
    assert_eq!(res.get("download").and_then(|d| d.get("written")), Some(&Value::Bool(true)));
    assert_eq!(s(&res, &["download", "name"]), "report.txt");
    let got = res.get("download").and_then(|d| d.get("downloaded")).expect("downloaded");
    let path = s(got, &["path"]).to_string();
    assert_eq!(path, format!("{}/report.txt", rig.dl_dir()));
    assert_eq!(s(got, &["rel"]), "s1/downloads/report.txt");
    let body = fs::read(&path).unwrap();
    assert_eq!(body, b"body of report.txt");
    assert_eq!(s(got, &["sha256"]), sha(&body), "the hash is of the bytes on disk");
    assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(files_in(&rig.dl_dir()), vec!["report.txt".to_string()], "the GUID name is gone");
    assert_eq!(fs::metadata(rig.dl_dir()).unwrap().mode() & 0o777, 0o700);
    assert!(s(&res, &["reason"]).contains("iris saved the download as report.txt (18 bytes, sha256 "), "{}", s(&res, &["reason"]));
    assert!(s(&res, &["reason"]).contains("mode 0600, never opened or run"));
}

#[test]
fn a_name_taken_by_an_earlier_download_gets_a_number_and_the_first_is_never_replaced() {
    let _g = serial();
    let rig = Rig::new("dl-taken", Some(Caps { cap: 25 * MIB, total: None, files: None }));
    let first = rig.download("n", "report.txt");
    let second = rig.download("n", "report.txt");
    assert_eq!(s(&first, &["download", "name"]), "report.txt", "{first:?}");
    assert_eq!(s(&second, &["download", "name"]), "report-2.txt", "{second:?}");
    assert_eq!(files_in(&rig.dl_dir()), vec!["report-2.txt".to_string(), "report.txt".to_string()]);
}

#[test]
fn hostile_names_a_page_chooses_never_leave_the_directory_and_are_never_runnable_by_name() {
    let _g = serial();
    let rig = Rig::new("dl-hostile", Some(Caps { cap: 25 * MIB, total: None, files: None }));
    let before = rig.tree();
    let names = [
        "../../escape.txt",
        "..\\..\\win-escape.txt",
        "/etc/cron.d/evil",
        ".bashrc",
        "run.sh",
        "-rf",
        "11111111-2222-4333-8444-555555555555",
        "evil\u{202e}txt.exe",
        "a/../../../../../../etc/passwd",
    ];
    let mut saved = 0;
    for name in names {
        let res = rig.download("n", name);
        let got = res.get("download").and_then(|d| d.get("downloaded")).unwrap_or_else(|| panic!("{name:?}: no download key in {res:?}"));
        let suggested = got.get("suggested").and_then(Value::as_str).map(str::to_string);
        if s(got, &["state"]) != "completed" {
            panic!("{name:?} (Chrome suggested {suggested:?}) was not saved: {got:?}");
        }
        saved += 1;
        let path = PathBuf::from(s(got, &["path"]));
        assert_eq!(path.parent().unwrap(), Path::new(&rig.dl_dir()), "{name:?} saved outside the directory: {path:?}");
        let leaf = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(!leaf.contains('/') && !leaf.contains('\\') && !leaf.starts_with('.') && !leaf.starts_with('-'), "{name:?} -> {leaf:?}");
        // the name iris chose is the rule's answer for what Chrome reported (a number may follow when two names collapse to one)
        let rule = sanitize_name(suggested.as_deref());
        let (stem, ext) = rule.rsplit_once('.').map_or((rule.as_str(), String::new()), |(a, b)| (a, format!(".{b}")));
        assert!(leaf == rule || (leaf.starts_with(&format!("{stem}-")) && leaf.ends_with(&ext)), "{name:?}: Chrome said {suggested:?}, the rule says {rule:?}, iris saved {leaf:?}");
        if ["run.sh", "evil\u{202e}txt.exe"].contains(&name) {
            assert!(leaf.ends_with(".download"), "{name:?} stays runnable by name: {leaf:?}");
        }
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o600, "{leaf}");
    }
    assert_eq!(saved, names.len());
    let listed = files_in(&rig.dl_dir());
    assert_eq!(listed.len(), names.len(), "{listed:?}");
    let new: Vec<String> = rig.tree().difference(&before).cloned().collect();
    assert!(new.iter().all(|p| p.starts_with("artifacts/s1/downloads/")), "a file landed outside the downloads directory: {new:?}");
}

#[test]
fn a_file_over_the_cap_is_refused_cancelled_and_leaves_nothing_on_disk() {
    let _g = serial();
    let rig = Rig::new("dl-cap", Some(Caps { cap: MIB, total: None, files: None }));
    let res = rig.download("big", "big.bin");
    assert_eq!(res.get("download").and_then(|d| d.get("written")), Some(&Value::Bool(false)), "{res:?}");
    assert_eq!(s(&res, &["download", "state"]), "refused-too-large", "{res:?}");
    assert!(s(&res, &["download", "downloaded", "reason"]).contains("cap of 1 MiB"), "{res:?}");
    assert!(s(&res, &["reason"]).contains("the download was not saved (refused-too-large"), "{}", s(&res, &["reason"]));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(files_in(&rig.dl_dir()), Vec::<String>::new(), "nothing, not the GUID file or its partial, stays behind");
}

#[test]
fn the_file_count_cap_refuses_the_next_download_and_writes_nothing_for_it() {
    let _g = serial();
    let rig = Rig::new("dl-count", Some(Caps { cap: 25 * MIB, total: None, files: Some(2) }));
    for n in ["one.txt", "two.txt"] {
        assert_eq!(s(&rig.download("n", n), &["download", "state"]), "completed");
    }
    let third = rig.download("n", "three.txt");
    assert_eq!(s(&third, &["download", "state"]), "refused-too-many", "{third:?}");
    assert!(s(&third, &["download", "downloaded", "reason"]).contains("already holds 2 downloads"));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(files_in(&rig.dl_dir()), vec!["one.txt".to_string(), "two.txt".to_string()]);
}

#[test]
fn the_session_total_cap_refuses_the_download_that_would_pass_it() {
    let _g = serial();
    let rig = Rig::new("dl-total", Some(Caps { cap: 2 * MIB, total: Some(MIB + MIB / 2), files: None }));
    assert_eq!(s(&rig.download("mid", "a.dat"), &["download", "state"]), "completed");
    let second = rig.download("mid", "b.dat");
    assert_eq!(s(&second, &["download", "state"]), "refused-total-size", "{second:?}");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(files_in(&rig.dl_dir()), vec!["a.dat".to_string()]);
}

#[test]
fn a_downloads_directory_swapped_for_a_link_after_the_opt_in_is_never_written_through_by_iris() {
    let _g = serial();
    let rig = Rig::new("dl-swap", Some(Caps { cap: 25 * MIB, total: None, files: None }));
    let evil = rig.private.root.join("evil");
    fs::create_dir_all(&evil).unwrap();
    fs::remove_dir_all(rig.dl_dir()).unwrap();
    symlink(&evil, rig.dl_dir()).unwrap();
    let res = rig.download("n", "report.txt");
    let got = res.get("download").and_then(|d| d.get("downloaded")).unwrap_or_else(|| panic!("{res:?}"));
    assert_ne!(s(got, &["state"]), "completed", "{res:?}");
    assert_eq!(res.get("download").and_then(|d| d.get("written")), Some(&Value::Bool(false)));
    assert!(!evil.join("report.txt").exists(), "iris named nothing inside the link's target");
    assert!(fs::read_dir(&evil).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().ends_with(".txt")), "no named file in the target");
}

#[test]
fn a_credential_in_a_file_name_does_not_become_the_name_and_is_not_in_the_result() {
    let _g = serial();
    let rig = Rig::new("dl-secret", Some(Caps { cap: 25 * MIB, total: None, files: None }));
    let door = rig.door();
    let secrets = vec!["hunter2-secret".to_string()];
    let mark = downloads::begin(&rig.browser, &door, &secrets);
    let js = format!("(function(){{var a=document.createElement('a');a.href='/n/{}';a.download='';document.body.appendChild(a);a.click();return 1}})()", hex("tax-hunter2-secret.pdf"));
    rig.browser.page_world_evaluate(&rig.page.session, &js, within(10)).expect("the click");
    rig.started(mark);
    let res = dict(vec![("state", Value::Str("acted".into())), ("reason", Value::Str("clicked".into()))]);
    let out = downloads::finish(&rig.browser, &door, &secrets, mark, res);
    let text = format!("{out:?}");
    assert!(!text.contains("hunter2-secret"), "the credential reached the result: {text}");
    assert_eq!(out.get("download").and_then(|d| d.get("downloaded")).and_then(|d| d.get("renamed")), Some(&Value::Bool(true)), "{out:?}");
    let listed = files_in(&rig.dl_dir());
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(!listed[0].contains("hunter2"), "the credential is the file's name on disk: {listed:?}");
    assert!(listed[0].starts_with("download-") && listed[0].ends_with(".pdf"), "{listed:?}");
}

#[test]
fn a_second_download_a_page_starts_during_the_wait_is_not_this_steps_and_is_not_counted() {
    let _g = serial();
    let rig = Rig::new("dl-second", Some(Caps { cap: 25 * MIB, total: None, files: None }));
    let res = rig.download_then_a_page_timer_starts_another("first.txt", "second.txt");
    // the frozen `downloads.finish` builds its row list ONCE, so the step waits for, settles and reports the first download only
    let dl = res.get("download").expect("download");
    assert_eq!(dl.get("count"), Some(&Value::Int(1)), "one download is this step's: {res:?}");
    assert!(matches!(dl.get("downloads"), Some(Value::List(l)) if l.len() == 1), "{res:?}");
    assert_eq!(s(dl, &["name"]), "first.txt", "{res:?}");
    assert_eq!(s(dl, &["state"]), "completed", "{res:?}");
    assert!(!s(&res, &["reason"]).contains("more)"), "no \"(and N more)\" for a download the step did not start: {}", s(&res, &["reason"]));
    // the second one was started during the wait and is the tracker's: a later call settles it (here `begin`, the door every step opens with)
    assert!(rig.browser.downloads(|t| t.entries.len()) == 2, "the page did start a second download");
    let again = downloads::begin(&rig.browser, &rig.door(), &[]);
    assert!(again.is_some());
    assert_eq!(files_in(&rig.dl_dir()), vec!["first.txt".to_string(), "second.txt".to_string()], "the second is saved by the next call, not lost");
}
