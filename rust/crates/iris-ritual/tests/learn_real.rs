//! P8-43, against the real browser: the crawl and the measure of `learn`. The cases the frozen `tests/test_learn.py` held against its real binary
//! (the crawl finds links and is bounded, respects its wall clock, reports a page with no links, reads only same-origin web links, and a route that is a file
//! has no samples) at the level the engine reads them. The contract cases `st-cli-learn-*` run the same engine through the front binary.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::{Duration, Instant};

use common::*;
use iris_cdp::{Browser, Deadline, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::learn;

const SEED: &str = "<body><a href=\"/a\">a</a><a href=\"/b\">b</a><a href=\"/c\">c</a></body>";
const LEAF: &str = "<body><p>a leaf with no links</p></body>";

struct Rig {
    // declaration order is drop order: the browser ends before its profile directory is removed
    browser: Browser,
    page: Page,
    _profile: ProfileDir,
}

impl Rig {
    fn new() -> Rig {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let opts = LaunchOptions::new(chrome(), profile.path());
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        let page = browser.attach_page(Deadline::after(Duration::from_secs(15))).unwrap_or_else(|e| panic!("attach: {e}"));
        Rig { browser, page, _profile: profile }
    }
}

fn site() -> Fixture {
    Fixture::start(|seen, _| match seen.path.as_str() {
        "/" => Reply::html(SEED),
        "/doc.pdf" => Reply { status: 200, headers: vec![("Content-Type".into(), "application/pdf".into())], body: b"%PDF-1.4\n%%EOF\n".to_vec() },
        _ => Reply::html(LEAF),
    })
}

fn crawl(rig: &Rig, site: &Fixture, depth: i64, max_routes: usize, deadline: Option<Instant>) -> (Vec<String>, Vec<learn::Unreachable>) {
    learn::crawl(&rig.browser, &rig.page, &site.url("/"), depth, max_routes, deadline, 15.0, 0.5, &[], None).expect("an unpinned crawl is never refused")
}

#[test]
fn the_crawl_finds_links_and_is_bounded() {
    let _g = serial();
    let s = site();
    let rig = Rig::new();
    let (routes, _) = crawl(&rig, &s, 2, 30, None);
    assert_eq!(routes, vec!["/", "/a", "/b", "/c"], "the crawl follows the three links");
    // BOUNDED: the same crawl stops at the route cap
    let (capped, _) = crawl(&rig, &s, 2, 2, None);
    assert_eq!(capped, vec!["/", "/a"], "max_routes is a bound");
    // depth 0 reads no page at all
    let (flat, _) = crawl(&rig, &s, 0, 30, None);
    assert_eq!(flat, vec!["/"]);
}

#[test]
fn the_crawl_respects_its_wall_clock() {
    let _g = serial();
    let s = site();
    let rig = Rig::new();
    // a deadline that has already passed: only the start route, and nothing was read to follow
    let past = Instant::now().checked_sub(Duration::from_secs(1)).expect("an instant one second ago");
    let (routes, _) = crawl(&rig, &s, 2, 30, Some(past));
    assert_eq!(routes, vec!["/"], "an expired wall clock stops the crawl before it follows anything");
    // the control: no deadline follows
    let (control, _) = crawl(&rig, &s, 2, 30, None);
    assert!(control.len() > 1, "{control:?}");
}

#[test]
fn a_page_offering_no_links_is_reported_not_passed_over() {
    let _g = serial();
    let s = Fixture::start(|_, _| Reply::html(LEAF));
    let rig = Rig::new();
    let (routes, unreachable) = crawl(&rig, &s, 2, 30, None);
    assert_eq!(routes, vec!["/"]);
    assert_eq!(unreachable.len(), 1, "a crawl that found nothing must say so");
    assert!(unreachable[0].reason.contains("no same-origin links"), "{}", unreachable[0].reason);
    // the control: a page with links reports nothing
    let linked = site();
    let (_, none) = crawl(&rig, &linked, 1, 30, None);
    assert!(none.iter().all(|u| u.route != "/"), "{}", none.len());
}

#[test]
fn only_same_origin_web_links_are_routes() {
    let _g = serial();
    let s = Fixture::start(|seen, _| {
        if seen.path == "/" {
            Reply::html("<body><a href=\"/real\">r</a><a href=\"file:///etc/hostname\">f</a><a href=\"javascript:void(0)\">j</a><a href=\"view-source:http://127.0.0.1/\">v</a><a href=\"chrome://version\">c</a><a href=\"http://other.invalid/x\">o</a></body>")
        } else {
            Reply::html(LEAF)
        }
    });
    let rig = Rig::new();
    let (routes, _) = crawl(&rig, &s, 1, 30, None);
    assert_eq!(routes, vec!["/", "/real"], "no file, javascript, view-source, chrome or foreign-origin link is a route");
}

#[test]
fn a_route_that_is_a_file_has_no_samples_and_says_why() {
    let _g = serial();
    let s = site();
    let rig = Rig::new();
    let rows = learn::measure(&rig.browser, &rig.page, &s.url("/"), &["/doc.pdf".to_string()], 1, 1.5, None, 15.0, None).expect("an unpinned film is never refused");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].samples, 0, "a film of about:blank is not a sample of the route");
    assert!(rows[0].notes.iter().any(|n| n.contains("could not visit this route")), "{:?}", rows[0].notes);
    // the control: a page route has its sample
    let rows = learn::measure(&rig.browser, &rig.page, &s.url("/"), &["/a".to_string()], 1, 1.5, None, 15.0, None).expect("an unpinned film is never refused");
    assert_eq!(rows[0].samples, 1, "{:?}", rows[0].notes);
}
