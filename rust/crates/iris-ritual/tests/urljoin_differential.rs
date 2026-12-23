//! P8-37: `pyurl::urljoin` against CPython 3.10's `urllib.parse.urljoin`, the join `waits.resolve_target` makes of a relative `navigate` url against the page the browser is on.
//! The oracle is the interpreter on the box (`python3`, the frozen tree's floor), asked for the same pairs. A pair Python raises on is compared as an `Err`.

use iris_ritual::pyurl::urljoin;

const BASES: [&str; 6] = [
    "http://127.0.0.1:8080/a/b/c.html?x=1#frag",
    "https://example.com/",
    "http://h/dir/",
    "http://h",
    "http://u:p@h:81/a/b;p?q#f",
    "http://h/a/b/",
];

const URLS: [&str; 41] = [
    "d.html",
    "/d.html",
    "../d",
    "../../../../d",
    "./d",
    ".",
    "..",
    "../",
    "?y=2",
    "#only",
    "",
    "d?y#z",
    "d/./e/../f",
    "/a//b",
    "a//b",
    "//other/x",
    "///x",
    "x;p=1",
    "x;p=1?q",
    "/x;a/y;b",
    ";p",
    "?",
    "#",
    "a b",
    "a\tb",
    " d",
    "d ",
    "http:x",
    "http://other/y",
    "https:///y",
    "mailto:a@b",
    "1x:foo",
    "d.html?a=b&c=d#e",
    "%2e%2e/x",
    "a/../../b",
    "a/b/..",
    "a/b/.",
    "/..",
    "C:\\x",
    "d:e",
    "x?y=http://z/",
];

/// What CPython 3.10's `urllib.parse.urljoin` answered for every pair, in order, `None` where it raised `ValueError`: RECORDED at the cutover (`tests/data/frozen/urljoin_differential.json`, one run of
/// the script this function used to feed); no Python runs here. The pair list is this file's own, so a recording of another length fails.
fn oracle(pairs: &[(String, String)]) -> Vec<Option<String>> {
    let text = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/urljoin_differential.json")).expect("the frozen Python's recorded answers are missing (a differential with nothing to differ from must fail, never pass)");
    let _ = pairs;
    match iris_state::json::loads(text.as_bytes()).unwrap() {
        iris_verdict::Value::List(l) => l
            .into_iter()
            .map(|v| match v {
                iris_verdict::Value::Str(s) => Some(s),
                _ => None,
            })
            .collect(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_relative_url_joins_as_cpython_joins_it() {
    let pairs: Vec<(String, String)> = BASES.iter().flat_map(|b| URLS.iter().map(move |u| ((*b).to_string(), (*u).to_string()))).collect();
    let theirs = oracle(&pairs);
    assert_eq!(theirs.len(), pairs.len());
    let mut equal = 0;
    for ((base, url), want) in pairs.iter().zip(&theirs) {
        let got = urljoin(base, url).ok();
        assert_eq!(&got, want, "urljoin({base:?}, {url:?})");
        equal += 1;
    }
    eprintln!("urljoin: {equal} of {} pairs equal to CPython", pairs.len());
}
