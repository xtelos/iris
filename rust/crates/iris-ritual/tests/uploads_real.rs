//! P8-38, the upload verb against the real `chrome-headless-shell` (I-6, T-18): what the PAGE is handed, and what iris says about it afterwards.
//!
//! * **The page never receives the caller's path, only the private copy.** `DOM.getFileInfo` on the input's `File` returns the path Chrome holds for it: it must be under the session's
//!   `uploads/` directory and never the file the caller named, and a file swapped for different bytes after the call changes nothing the page reads.
//! * **A read-back mismatch is `unverified`, never `uploaded`**: a change handler that rewrote or cleared the input, or removed it, is named.
//! * **Every refusal dispatches nothing**: a disabled input, one that takes a single file, a directory picker, a credential name and a stale ref leave the input empty and make no copy.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::*;
use iris_cdp::codec::dict;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::acts::NoHooks;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::observe::{self, RefTable};
use iris_ritual::settle::RealClock;
use iris_ritual::uploads::{self, Judge, MIB};
use iris_state::dirs::Platform;
use iris_state::json;
use iris_verdict::Value;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

fn sha(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

struct Rig {
    browser: Browser,
    page: Page,
    state: ActState,
    refs: RefTable,
    private: Private,
    base: PathBuf,
    root: String,
    stage: String,
    _profile: ProfileDir,
    _site: Option<Fixture>,
}

impl Rig {
    fn new(name: &str) -> Rig {
        Rig::with(name, DialogPolicy::Dismiss)
    }

    /// A browser, a private root the human named (`base/up`), iris's own state beside it (`base/state`, never inside it) and a session artifact directory.
    fn with(name: &str, dialogs: DialogPolicy) -> Rig {
        let base = std::env::temp_dir().join(format!("iris-up-real-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        for d in ["up", "state/artifacts/s1", "outside"] {
            fs::create_dir_all(base.join(d)).unwrap();
        }
        fs::set_permissions(base.join("state/artifacts/s1"), fs::Permissions::from_mode(0o700)).unwrap();
        let mut private = Private::new(name);
        private.set("IRIS_SESSIONS", &base.join("state/sessions.json").to_string_lossy());
        private.set("IRIS_STATE", &base.join("state/servers.json").to_string_lossy());
        let root = fs::canonicalize(base.join("up")).unwrap().to_string_lossy().into_owned();
        let stage = base.join("state/artifacts/s1").to_string_lossy().into_owned();
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = dialogs;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        {
            let mut st = browser.emulated();
            st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
            st.dpr = Some(1.0);
        }
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        Rig { browser, page, state: ActState::default(), refs: RefTable::default(), private, base, root, stage, _profile: profile, _site: None }
    }

    fn open(&mut self, body: &str) {
        let html = format!("<!doctype html><meta charset=utf-8><title>t</title>{body}");
        let site = Fixture::start(move |_, _| Reply::html(&html));
        self.browser.navigate(&self.page, &site.url("/"), within(20)).expect("navigate");
        self.browser.evidence_arm();
        self.refs = RefTable::default();
        observe::observe(&self.browser, &self.page, &mut self.refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new());
        self._site = Some(site);
    }

    fn put(&self, rel: &str, bytes: &[u8]) -> String {
        let p = PathBuf::from(&self.root).join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, bytes).unwrap();
        p.to_string_lossy().into_owned()
    }

    fn token(&self, name: &str) -> String {
        self.refs
            .observed()
            .iter()
            .find(|r| r.name.contains(name))
            .unwrap_or_else(|| panic!("no ref named {name:?} in {:?}", self.refs.observed().iter().map(|r| (r.role.clone(), r.name.clone())).collect::<Vec<_>>()))
            .token
            .clone()
    }

    fn upload(&mut self, name: &str, paths: &[&str]) -> Value {
        let token = self.token(name);
        self.upload_token(&token, paths)
    }

    fn upload_token(&mut self, token: &str, paths: &[&str]) -> Value {
        let raws = Value::List(paths.iter().map(|p| Value::Str((*p).to_string())).collect());
        let judge = Judge::new(&self.private.env, Platform::Linux, None);
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.state);
        judge
            .upload(&mut d, &self.refs, token, Some(&raws), &self.root, 25 * MIB, Some("blackhole"), None, 10.0, &self.stage, &mut NoHooks)
            .expect("a step")
    }

    fn js(&self, expr: &str) -> Value {
        self.browser.page_world_evaluate(&self.page.session, &format!("JSON.stringify({expr})"), within(10)).map_or(Value::Null, |v| match v {
            Value::Str(s) => json::loads_probe(s.as_bytes()).expect("json"),
            other => other,
        })
    }

    /// What the page reads of the input's first file, through its own `File.text()` (the page's world, as a page's script would).
    fn page_reads(&self, id: &str) -> String {
        self.browser
            .page_world_evaluate(&self.page.session, &format!("window.got=null;document.getElementById('{id}').files[0].text().then(function(t){{window.got=t}},function(e){{window.got='ERR '+e}});1"), within(10))
            .expect("start the read");
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            if let Value::Str(t) = self.js("window.got") {
                return t;
            }
            assert!(Instant::now() < end, "the page's read of its file never finished");
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// The path Chrome holds for the input's first `File` (`DOM.getFileInfo`): the answer to "what was the page handed".
    fn chrome_path(&self, id: &str) -> String {
        // the test's own door onto the PAGE'S world (the File object the page holds), then `DOM.getFileInfo` on it
        let file = self
            .browser
            .page_world(
                Some(&self.page.session),
                "Runtime.evaluate",
                dict(vec![("expression", Value::Str(format!("document.getElementById('{id}').files[0]"))), ("returnByValue", Value::Bool(false))]),
                within(10),
            )
            .unwrap_or_else(|e| panic!("evaluate: {e}"));
        let file_id = file.get("result").and_then(|r| r.get("objectId")).cloned().unwrap_or_else(|| panic!("no File object in {file:?}"));
        let info = self.browser.call(Some(&self.page.session), "DOM.getFileInfo", dict(vec![("objectId", file_id)]), within(10)).unwrap_or_else(|e| panic!("DOM.getFileInfo: {e}"));
        info.get("path").and_then(Value::as_str).unwrap_or_else(|| panic!("no path in {info:?}")).to_string()
    }

    fn staged_dirs(&self) -> Vec<String> {
        let up = format!("{}/uploads", self.stage);
        let mut v: Vec<String> = fs::read_dir(&up).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn state(v: &Value) -> &str {
    v.get("state").and_then(Value::as_str).unwrap_or_else(|| panic!("no state in {v:?}"))
}

fn block<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get("upload").and_then(|b| b.get(key)).unwrap_or_else(|| panic!("no upload.{key} in {v:?}"))
}

const PAGE: &str = "<input id=one type=file aria-label='Pick one'>\
<input id=many type=file multiple aria-label='Pick many'>\
<input id=dir type=file webkitdirectory aria-label='Pick dir'>\
<input id=off type=file disabled aria-label='Pick off'>\
<input id=txt type=text aria-label='Plain text'>";

#[test]
fn the_page_is_handed_the_private_copy_and_never_the_callers_own_path() {
    let _g = serial();
    let mut rig = Rig::new("copy");
    rig.open(PAGE);
    let theirs = rig.put("photo.txt", b"the callers bytes");
    let res = rig.upload("Pick one", &["photo.txt"]);
    assert_eq!(state(&res), "uploaded", "{res:?}");
    // what Chrome holds for the File is a path under the session's uploads directory, never the file the caller named
    let held = rig.chrome_path("one");
    assert_ne!(held, theirs, "the page was handed the CALLER'S path");
    assert!(held.starts_with(&format!("{}/uploads/n", rig.stage)), "{held}");
    assert!(held.ends_with("/1/photo.txt"), "{held}");
    // a private file in a private directory, with the caller's bytes
    let meta = fs::metadata(&held).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read(&held).unwrap(), b"the callers bytes");
    let dir = PathBuf::from(&held).parent().unwrap().parent().unwrap().to_path_buf();
    assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    // the result says what the page can now do, and where
    assert_eq!(block(&res, "page_can_read"), &Value::Bool(true));
    assert_eq!(block(&res, "count"), &Value::Int(1));
    assert!(block(&res, "origin").as_str().is_some_and(|o| o.starts_with("http://127.0.0.1:")), "{:?}", block(&res, "origin"));
    let staged = match block(&res, "staged") {
        Value::List(l) => l.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(staged[0].get("sha256").and_then(Value::as_str), Some(sha(b"the callers bytes").as_str()));
    // no path of the caller's is in the result
    let shown = format!("{res:?}");
    assert!(!shown.contains(&rig.root), "the result names the caller's directory: {shown}");
    assert_eq!(rig.page_reads("one"), "the callers bytes");
}

#[test]
fn a_file_swapped_for_other_bytes_after_the_call_changes_nothing_the_page_reads() {
    let _g = serial();
    let mut rig = Rig::new("swap");
    rig.open(PAGE);
    let theirs = rig.put("photo.txt", b"original bytes");
    let res = rig.upload("Pick one", &["photo.txt"]);
    assert_eq!(state(&res), "uploaded", "{res:?}");
    // the caller's file is replaced (and then removed) after the dispatch: the page holds a copy
    fs::write(&theirs, b"swapped in later!").unwrap();
    assert_eq!(rig.page_reads("one"), "original bytes");
    // appended to, truncated, renamed away and removed: the page's copy is not the caller's file (the five `bt-up-copy-survives-original-*` shapes the MCP face holds)
    let mut f = fs::OpenOptions::new().append(true).open(&theirs).unwrap();
    std::io::Write::write_all(&mut f, b" more").unwrap();
    assert_eq!(rig.page_reads("one"), "original bytes");
    fs::File::create(&theirs).unwrap().set_len(3).unwrap();
    assert_eq!(rig.page_reads("one"), "original bytes");
    fs::rename(&theirs, format!("{theirs}.moved")).unwrap();
    assert_eq!(rig.page_reads("one"), "original bytes");
    fs::remove_file(format!("{theirs}.moved")).unwrap();
    assert_eq!(rig.page_reads("one"), "original bytes");
}

#[test]
fn a_page_that_rewrote_the_input_after_the_call_is_read_back_as_unverified_never_uploaded() {
    let _g = serial();
    let mut rig = Rig::new("rewrite");
    rig.open(
        "<input id=f type=file aria-label='Pick one'><script>document.getElementById('f').addEventListener('change',function(){\
         var dt=new DataTransfer();dt.items.add(new File(['swapped'],'other.txt'));this.files=dt.files;});</script>",
    );
    rig.put("photo.txt", b"what the caller meant");
    let res = rig.upload("Pick one", &["photo.txt"]);
    assert_eq!(state(&res), "unverified:upload-readback", "{res:?}");
    assert_ne!(state(&res), "uploaded");
    assert_eq!(block(&res, "page_can_read"), &Value::Bool(true));
    assert!(res.get("reason").and_then(Value::as_str).is_some_and(|r| r.contains("other names or sizes")), "{res:?}");
    // the read-back rows name what the input holds now, not what iris sent
    let rows = match block(&res, "files") {
        Value::List(l) => l.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(rows[0].get("name").and_then(Value::as_str), Some("other.txt"));
}

#[test]
fn a_page_that_cleared_the_input_is_a_count_mismatch_and_a_page_that_removed_it_is_not_uploaded() {
    let _g = serial();
    let mut rig = Rig::new("clear");
    rig.open("<input id=f type=file aria-label='Pick one'><script>document.getElementById('f').addEventListener('change',function(){this.value=''});</script>");
    rig.put("photo.txt", b"x");
    let res = rig.upload("Pick one", &["photo.txt"]);
    assert_eq!(state(&res), "unverified:upload-readback", "{res:?}");
    assert!(res.get("reason").and_then(Value::as_str).is_some_and(|r| r.contains("now holds 0")), "{res:?}");
    let mut rig = Rig::new("remove");
    rig.open("<div id=host><input id=f type=file aria-label='Pick one'></div><script>document.getElementById('f').addEventListener('change',function(){document.getElementById('host').remove()});</script>");
    rig.put("photo.txt", b"x");
    let res = rig.upload("Pick one", &["photo.txt"]);
    assert_eq!(state(&res), "unverified:upload-readback", "{res:?}");
}

/// P8-38 final sweep: the mutant that turned an unreadable read-back into a pass survived. It is reachable from a real page without any test double: a change handler that navigates away
/// (the call returns, the old document is gone before the read) leaves a backend node id that names nothing, so the read is a browser error, `held` is `None` and the verb says it could
/// NOT read the input back. The page cannot fake the other unreadable shapes (a malformed answer) because the read runs in iris's isolated world, whose `files`, `JSON` and `Array` the page
/// cannot reach (P6-13); those parse branches are unreachable from a page and are not tested, only this browser-error one is.
#[test]
fn a_page_that_navigates_away_after_the_call_leaves_a_read_back_iris_could_not_make_and_it_is_not_uploaded() {
    let _g = serial();
    let mut rig = Rig::new("navaway");
    rig.open("<input id=f type=file aria-label='Pick one'><script>document.getElementById('f').addEventListener('change',function(){location.replace('about:blank')});</script>");
    rig.put("photo.txt", b"x");
    let res = rig.upload("Pick one", &["photo.txt"]);
    assert_eq!(state(&res), "unverified:upload-readback", "{res:?}");
    assert_ne!(state(&res), "uploaded");
    assert!(res.get("reason").and_then(Value::as_str).is_some_and(|r| r.contains("could NOT read the input back")), "{res:?}");
    assert_eq!(block(&res, "page_can_read"), &Value::Bool(true));
    assert_eq!(block(&res, "files"), &Value::Null, "no rows were read, so none are invented: {res:?}");
}

#[test]
fn an_input_inside_a_frame_is_named_and_nothing_is_sent_to_it() {
    let _g = serial();
    let mut rig = Rig::new("frame");
    rig.open("<iframe srcdoc=\"<input type=file aria-label='Pick framed'>\" width=300 height=60></iframe>");
    rig.put("photo.txt", b"x");
    let res = rig.upload("Pick framed", &["photo.txt"]);
    assert_eq!(state(&res), "unverified:upload-target", "{res:?}");
    assert_eq!(block(&res, "cause").as_str(), Some("frame"), "{res:?}");
    assert!(rig.staged_dirs().is_empty(), "nothing is copied for an input iris will not fill");
}

#[test]
fn an_input_that_cannot_take_what_was_asked_is_refused_and_nothing_is_copied_or_sent() {
    let _g = serial();
    let mut rig = Rig::new("targets");
    rig.open(PAGE);
    rig.put("a.txt", b"a");
    rig.put("b.txt", b"b");
    // a single-file input given two paths: Chrome would silently keep one
    let res = rig.upload("Pick one", &["a.txt", "b.txt"]);
    assert_eq!(state(&res), "refused:upload-path", "{res:?}");
    assert_eq!(block(&res, "cause"), &Value::Str("multiple".into()));
    // a disabled one, a directory picker, and an element that is no file input at all
    let res = rig.upload("Pick off", &["a.txt"]);
    assert_eq!((state(&res), block(&res, "cause")), ("unverified:upload-target", &Value::Str("disabled".into())), "{res:?}");
    let res = rig.upload("Pick dir", &["a.txt"]);
    assert_eq!((state(&res), block(&res, "cause")), ("unverified:upload-target", &Value::Str("directory-input".into())), "{res:?}");
    let res = rig.upload("Plain text", &["a.txt"]);
    assert_eq!((state(&res), block(&res, "cause")), ("unverified:upload-target", &Value::Str("not-file-input".into())), "{res:?}");
    // nothing was copied, and no input holds a file
    assert!(rig.staged_dirs().is_empty(), "{:?}", rig.staged_dirs());
    assert_eq!(rig.js("[document.getElementById('one').files.length,document.getElementById('many').files.length]"), Value::List(vec![Value::Int(0), Value::Int(0)]));
    // the same two files into a `multiple` input are delivered, in order
    let res = rig.upload("Pick many", &["a.txt", "b.txt"]);
    assert_eq!(state(&res), "uploaded", "{res:?}");
    assert_eq!(block(&res, "count"), &Value::Int(2));
    assert_eq!(rig.js("Array.from(document.getElementById('many').files).map(function(f){return f.name})"), Value::List(vec![Value::Str("a.txt".into()), Value::Str("b.txt".into())]));
}

/// P8-38 final sweep: the mutant that treated a pixel ref as an element survived once the descriptor test stopped killing it by accident. A ref `act --at` minted names a POINT, so
/// iris cannot know a file input is under it: `unverified:upload-target` with the cause `pixel` (python `test_a_pixel_ref_and_an_unknown_ref_are_refused`), before the page is read at all.
/// Without the branch the stamped ref would go on to be read as an element (here a backend node id of 0, so a different cause), so the cause pins it.
#[test]
fn a_ref_that_names_a_point_and_not_an_element_is_refused_before_the_page_is_read() {
    let _g = serial();
    let mut rig = Rig::new("pixel");
    rig.open(PAGE);
    rig.put("a.txt", b"a");
    let stamp = dict(vec![("x", Value::Int(20)), ("y", Value::Int(20))]);
    let token = rig.refs.add_stamped(None, "pixel", "20,20", None, Some(stamp)).token.clone();
    let res = rig.upload_token(&token, &["a.txt"]);
    assert_eq!((state(&res), block(&res, "cause")), ("unverified:upload-target", &Value::Str("pixel".into())), "{res:?}");
    assert!(res.get("reason").and_then(Value::as_str).is_some_and(|r| r.contains("names a point, not an element")), "{res:?}");
    assert!(rig.staged_dirs().is_empty(), "{:?}", rig.staged_dirs());
    assert_eq!(rig.js("document.getElementById('one').files.length"), Value::Int(0));
}

#[test]
fn a_path_the_judge_refuses_never_reaches_the_page_and_a_credential_is_not_even_looked_up() {
    let _g = serial();
    let mut rig = Rig::new("refused");
    rig.open(PAGE);
    rig.put(".env", b"SECRET=1");
    rig.put("ok.txt", b"ok");
    let outside = rig.base.join("outside/loot.txt");
    fs::write(&outside, b"not yours").unwrap();
    let link = format!("{}/innocent.txt", rig.root);
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let outside = outside.to_string_lossy().into_owned();
    for (paths, state_want, cause) in [
        (vec![".env"], "refused:credential-path", "credential"),
        (vec!["ok.txt", "../outside/loot.txt"], "refused:upload-path", "bad-path"),
        (vec![outside.as_str()], "refused:upload-path", "not-in-root"),
        (vec!["innocent.txt"], "refused:upload-path", "not-in-root"),
        (vec!["missing.txt"], "refused:upload-path", "not-in-root"),
    ] {
        let res = rig.upload("Pick many", &paths);
        assert_eq!((state(&res), block(&res, "cause")), (state_want, &Value::Str(cause.into())), "{paths:?}: {res:?}");
        assert_eq!(rig.js("document.getElementById('many').files.length"), Value::Int(0), "{paths:?}: the page was handed a file");
    }
    assert!(rig.staged_dirs().is_empty());
}

#[test]
fn a_dialog_the_change_handler_raises_inside_the_call_is_unverified_and_the_files_may_already_be_in() {
    let _g = serial();
    let mut rig = Rig::with("dialog", DialogPolicy::Hold);
    rig.open("<input id=f type=file aria-label='Pick one'><script>document.getElementById('f').addEventListener('change',function(){confirm('keep it?')});</script>");
    rig.put("photo.txt", b"x");
    let res = rig.upload("Pick one", &["photo.txt"]);
    assert_eq!(state(&res), "unverified:dialog", "{res:?}");
    assert_eq!(block(&res, "page_can_read"), &Value::Bool(true));
}

#[test]
fn a_ref_that_no_longer_names_an_input_is_stale_and_nothing_is_sent() {
    let _g = serial();
    let mut rig = Rig::new("stale");
    rig.open(PAGE);
    rig.put("a.txt", b"a");
    let token = rig.token("Pick one");
    rig.js("document.getElementById('one').remove()");
    let res = rig.upload_token(&token, &["a.txt"]);
    assert!(state(&res).starts_with("unverified:"), "{res:?}");
    assert_ne!(state(&res), "uploaded");
    assert!(rig.staged_dirs().is_empty());
}

#[test]
fn a_session_without_the_opt_in_answers_off_and_looks_at_nothing() {
    let off = uploads::off_result();
    assert_eq!(state(&off), "refused:uploads-off");
    assert_eq!(block(&off, "page_can_read"), &Value::Bool(false));
    assert_eq!(block(&off, "files"), &Value::Null);
    // the judge in this module's own world is the one the verb builds
    let rig_less = Private::new("off");
    let judge = Judge::new(&rig_less.env, Platform::Linux, None);
    assert!(judge.credential_cause("/tmp/a/b/ok.txt", false, Some(&[])).is_none());
}
