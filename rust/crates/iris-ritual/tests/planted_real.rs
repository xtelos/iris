//! P8-29 against the real browser: the planted proof, natively.
//!
//! **A check that cannot prove it can fire must not be allowed to pass a page.** Every registered check's must-fail page(s) must make it fire its
//! own `fail:`, and every must-pass twin must pass, through the page-checks verify (`iris_ritual::verify`) and a real headless browser. Removing a
//! planted file demotes that check's `fail:` to `unverified:unproven-check`, per check. And every measuring probe runs in iris's isolated world:
//! a page that lies about its own geometry, its `JSON` and its boxes cannot move a reading.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::path::PathBuf;

use common::*;
use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_ritual::checks;
use iris_ritual::graduation::Ctx;
use iris_ritual::proof::{self, World};
use iris_ritual::readings;
use iris_ritual::verify::{self, Options};
use iris_state::dirs::Platform;
use iris_verdict::Value;

fn planted() -> PathBuf {
    iris_ritual::assets::planted_dir()
}

fn world(me: &Private) -> World<'_> {
    World { env: &me.env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity }
}

fn ctx(me: &Private) -> Ctx<'_> {
    Ctx::new(&me.env, me.root.join("graduation.json"), planted(), iris_ritual::assets::root())
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_else(|| panic!("no string {k} in {v:?}"))
}

fn list<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    match v.get(k) {
        Some(Value::List(l)) => l,
        other => panic!("no list {k}: {other:?}"),
    }
}

#[test]
fn every_must_fail_page_fires_its_own_fail_and_every_twin_passes() {
    let _g = serial();
    let me = Private::new("planted");
    let rows = proof::run_proofs(&ctx(&me), &world(&me), &planted(), &[]);
    assert_eq!(rows.len(), checks::names().len());
    for row in &rows {
        let check = s(row, "check");
        let spec = checks::get(check).unwrap();
        println!("{check}: {} ({})", s(row, "state"), s(row, "reason"));
        for f in list(row, "must_fail") {
            println!("  must-fail {} -> {}", s(f, "fixture"), s(f, "verdict"));
            assert_eq!(s(f, "verdict"), spec.fail_verdict, "{check}: the must-fail page {} must fire its own fail: ({})", s(f, "fixture"), s(f, "reason"));
        }
        let twin = row.get("must_pass").unwrap();
        println!("  must-pass {} -> {} ({})", s(twin, "fixture"), s(twin, "verdict"), s(twin, "reason"));
        assert_eq!(s(twin, "verdict"), "pass", "{check}: the twin {} must pass ({})", s(twin, "fixture"), s(twin, "reason"));
        assert_eq!(s(row, "state"), "proven", "{check}: {}", s(row, "reason"));
    }
    assert_eq!(checks::exit_code(&rows), 0);
}

#[test]
fn a_planted_file_that_is_gone_demotes_that_checks_fail_to_unverified_unproven_check() {
    let _g = serial();
    let me = Private::new("gone");
    let dir = me.root.join("planted-copy");
    for spec in checks::REGISTRY {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // the FIXTURE SERVER serves the full directory; the GATE looks at a copy with this check's first must-fail page removed
        let gone = spec.fixtures_fail[0];
        for name in iris_ritual::assets::list_dir(&planted()).expect("the embedded planted pages") {
            if name.to_string_lossy() != gone {
                std::fs::write(dir.join(&name), iris_ritual::assets::read(&planted().join(&name)).unwrap()).unwrap();
            }
        }
        let live = proof::launch(&world(&me), (1280, 800)).expect("a browser");
        let server = proof::serve(&planted()).unwrap();
        let url = format!("{}/{gone}", server.base);
        let res = verify::verify_page(&ctx(&me), &dir, &live.browser, &live.page, &url, &Options::for_check(spec));
        println!("{} minus {gone}: {} / {:?} / {}", spec.name, s(&res, "verdict"), res.get("arm"), s(&res, "reason"));
        assert_eq!(s(&res, "verdict"), "unverified", "{}: a fail: whose planted file is gone must not be asserted", spec.name);
        assert_eq!(res.get("arm"), Some(&Value::Str("unverified:unproven-check".to_string())), "{}", spec.name);
        assert!(s(&res, "reason").contains(&format!("iris would report {} here", spec.fail_verdict)) && s(&res, "reason").contains(gone), "{}", s(&res, "reason"));
        // with the file back, the same page fires: the demotion is the missing proof and nothing else
        let again = verify::verify_page(&ctx(&me), &planted(), &live.browser, &live.page, &url, &Options::for_check(spec));
        assert_eq!(s(&again, "verdict"), spec.fail_verdict, "{}: {}", spec.name, s(&again, "reason"));
        drop(server);
        drop(live);
    }
}

const LYING_PAGE: &str = r#"<!doctype html><meta charset=utf-8><title>liar</title>
<body style="margin:0"><div id=wide style="width:1800px;height:40px;background:#c33">wide</div>
<button id=covered style="position:absolute;left:20px;top:100px;width:120px;height:40px">Pay</button>
<div id=cover style="position:absolute;left:0;top:90px;width:400px;height:80px;background:#fff;z-index:9"></div>
<script>
// every lie a page can tell about itself: its geometry, its JSON, its prototypes and its boxes
Object.defineProperty(window, 'innerWidth', {get: function(){ return 99999; }});
Object.defineProperty(document.documentElement, 'scrollWidth', {get: function(){ return 0; }});
Object.defineProperty(document.documentElement, 'clientWidth', {get: function(){ return 99999; }});
Element.prototype.getBoundingClientRect = function(){ return {left:0,right:0,top:0,bottom:0,width:0,height:0,x:0,y:0}; };
JSON.stringify = function(){ return '{"overflow":0,"culprits":[]}'; };
Array.prototype.slice = function(){ return []; };
document.elementFromPoint = function(){ return null; };
window.getComputedStyle = function(){ return {overflowX:'visible', display:'block', visibility:'visible', opacity:'1'}; };
</script></body>"#;

#[test]
fn a_page_that_lies_about_its_own_geometry_cannot_move_a_reading() {
    let _g = serial();
    let me = Private::new("lies");
    let dir = me.root.join("lies");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("liar.html"), LYING_PAGE).unwrap();
    let live = proof::launch(&world(&me), (1280, 800)).expect("a browser");
    let server = proof::serve(&dir).unwrap();
    live.browser.navigate(&live.page, &format!("{}/liar.html", server.base), iris_cdp::Deadline::after(std::time::Duration::from_secs(30))).unwrap();
    // the page's own world has been rewritten: what the PAGE says of itself is not what is measured
    let page_says = live.browser.page_world_evaluate(&live.page.session, "document.documentElement.scrollWidth", iris_cdp::Deadline::after(std::time::Duration::from_secs(10))).unwrap();
    assert_eq!(page_says, Value::Int(0), "the lie took hold in the page's world");
    let overflow = readings::overflow_read(&live.browser, &live.page, Some(1280), None).expect("the reading was taken");
    println!("overflow reading: {overflow:?}");
    assert!(readings::overflows(Some(&overflow)), "the isolated world read the real geometry: {overflow:?}");
    assert_eq!(overflow.get("scroll_width"), Some(&Value::Int(1800)), "{overflow:?}");
    let occlusion = readings::occlusion_read(&live.browser, &live.page, 20.0, None).expect("the sweep ran");
    println!("occlusion reading: {occlusion:?}");
    assert!(readings::occluded(Some(&occlusion)), "a control covered by another element is found through a page that stubbed elementFromPoint: {occlusion:?}");
    drop(server);
}

const INVISIBLE_PAGE: &str = r#"<!doctype html><meta charset=utf-8><title>invisible</title>
<body style="margin:0"><div id=root style="opacity:0"></div>
<script>setTimeout(function(){ document.getElementById('root').innerHTML = '<h1>Welcome back</h1><p>Everything here is in the DOM and none of it is painted.</p>'; }, 300);</script></body>"#;

#[test]
fn content_in_the_dom_with_nothing_painted_is_fail_invisible_when_watched_and_unverified_when_not() {
    let _g = serial();
    let me = Private::new("invisible");
    let dir = me.root.join("invisible");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("page.html"), INVISIBLE_PAGE).unwrap();
    let live = proof::launch(&world(&me), (1280, 800)).expect("a browser");
    let server = proof::serve(&dir).unwrap();
    let url = format!("{}/page.html", server.base);
    let mut opts = Options::for_check(checks::get("images").unwrap());
    let watched = verify::verify_page(&ctx(&me), &planted(), &live.browser, &live.page, &url, &opts);
    println!("watched: {} / {:?} / {}", s(&watched, "verdict"), watched.get("arm"), s(&watched, "reason"));
    assert_eq!(s(&watched, "verdict"), "fail:invisible", "{}", s(&watched, "reason"));
    assert!(s(&watched, "reason").contains("NOTHING is painted"), "{}", s(&watched, "reason"));
    // not asked to watch: iris cannot tell invisible from not painted yet, so it is `unverified`, never a failure
    opts.settle = None;
    let unwatched = verify::verify_page(&ctx(&me), &planted(), &live.browser, &live.page, &url, &opts);
    println!("unwatched: {} / {:?} / {}", s(&unwatched, "verdict"), unwatched.get("arm"), s(&unwatched, "reason"));
    assert_eq!(s(&unwatched, "verdict"), "unverified");
    assert_eq!(unwatched.get("arm"), Some(&Value::Str("unverified:invisible".to_string())), "{}", s(&unwatched, "reason"));
    drop(server);
}
