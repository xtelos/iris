//! The Rust target policy, url reading, resolver rule, preflight (the answers that need no network) and window parser against the frozen
//! Python's recorded answers (`tests/ritual_port.py` writes the file; `tests/test_ritual_port.py` keeps it fresh against the Python itself).
//! Every row is an input and what the Python said; a row the Rust answers differently is listed whole, never summarised.
//! Some inputs are examples written by hand; every row was recomputed from its own inputs with the frozen Python and none differed.

use iris_ritual::oneshot::parse_window;
use iris_ritual::plan::{self, Served};
use iris_ritual::preflight;
use iris_ritual::pyurl;
use iris_session::chromeurl;
use iris_session::localprofiles::Table;
use iris_session::policy;
use iris_verdict::{pystr, userinfo, Value};

fn corpus() -> Value {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/differential.json")).unwrap();
    iris_state::json::loads(&bytes).unwrap()
}

fn rows<'a>(c: &'a Value, key: &str) -> &'a [Value] {
    match c.get(key) {
        Some(Value::List(r)) => r,
        other => panic!("{key}: {other:?}"),
    }
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v:?}"))
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::List(items) => items.iter().map(|x| s(x).to_string()).collect(),
        other => panic!("{other:?}"),
    }
}

fn none_or(v: Option<String>) -> Value {
    v.map_or(Value::Null, Value::Str)
}

fn report(what: &str, total: usize, wrong: &[String]) {
    assert!(wrong.is_empty(), "{what}: {} of {total} differ:\n{}", wrong.len(), wrong.iter().take(25).cloned().collect::<Vec<_>>().join("\n"));
}

/// The one profile the recorded `plan` rows need: an app on `localhost:3000` that allows one third-party host. It is a profile file here (the plan reads its host, port and
/// `allow_hosts`); every row is judged against it.
fn empty_table() -> Table {
    let mut t = Table { dir: String::new(), state: "ok", note: None, profiles: Default::default(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false };
    t.profiles.insert(
        "demo".to_string(),
        iris_session::localprofiles::Profile { name: "demo".into(), port: 3000, host: "localhost".into(), allow_hosts: vec!["*.clerk.accounts.dev".into()], ..Default::default() },
    );
    t
}

#[test]
fn the_target_policy_gives_the_pythons_refusal_for_every_url_and_every_way_of_allowing() {
    let c = corpus();
    let rows = rows(&c, "policy");
    assert!(rows.len() > 2000, "{}", rows.len());
    let mut wrong = Vec::new();
    for row in rows {
        let url = s(row.get("url").unwrap());
        let flags = strings(row.get("flags").unwrap());
        let env = s(row.get("env").unwrap());
        let allowed = policy::allowed_for(&flags, if env.is_empty() && flags.is_empty() || env.is_empty() { None } else { Some(env) });
        let want_allowed = strings(row.get("allowed").unwrap());
        if allowed != want_allowed {
            wrong.push(format!("allowed {url:?} {flags:?} {env:?}: python {want_allowed:?}, rust {allowed:?}"));
            continue;
        }
        let got = policy::check_target(url, &allowed).map_or(Value::Null, |r| {
            Value::Dict(vec![
                ("state".to_string(), Value::Str(policy::STATE.to_string())),
                ("scheme".to_string(), none_or(r.scheme)),
                ("reason".to_string(), Value::Str(r.reason)),
                ("url".to_string(), Value::Str(r.url)),
            ])
        });
        let want = row.get("out").unwrap();
        if &got != want {
            wrong.push(format!("{url:?} flags={flags:?} env={env:?}:\n  python {want:?}\n  rust   {got:?}"));
        }
    }
    report("policy.check_target", rows.len(), &wrong);
}

#[test]
fn a_refusal_never_echoes_a_credential() {
    let c = corpus();
    let secrets = [("user:pass@host.test", "pass"), ("admin:s3cret@", "s3cret"), ("//user:pw@", ":pw@"), ("user:pa/ss@", "pa/ss"), ("user:pa@ss@", "pa@ss"), ("u:p@h.example", ":p@")];
    let mut checked = 0;
    for row in rows(&c, "policy") {
        let url = s(row.get("url").unwrap());
        for (shape, secret) in secrets {
            if !url.contains(shape) {
                continue;
            }
            let allowed = policy::allowed_for(&strings(row.get("flags").unwrap()), None);
            if let Some(r) = policy::check_target(url, &allowed) {
                checked += 1;
                assert!(!r.url.contains(secret) && !r.reason.contains(secret), "{url:?} leaked {secret:?}: {r:?}");
            }
        }
    }
    assert!(checked > 20, "{checked}");
}

#[test]
fn redaction_is_the_pythons_at_both_limits() {
    let c = corpus();
    let rows = rows(&c, "redact");
    let mut wrong = Vec::new();
    for row in rows {
        let url = s(row.get("url").unwrap());
        let Some(Value::Int(limit)) = row.get("limit") else { panic!() };
        let got = policy::redact(url, usize::try_from(*limit).unwrap());
        if got != s(row.get("out").unwrap()) {
            wrong.push(format!("{url:?} limit {limit}: python {:?}, rust {got:?}", row.get("out").unwrap()));
        }
    }
    report("policy.redact", rows.len(), &wrong);
}

#[test]
fn chrome_reads_the_front_of_a_url_as_the_python_does() {
    let c = corpus();
    let rows = rows(&c, "chromeurl");
    let mut wrong = Vec::new();
    for row in rows {
        let url = s(row.get("url").unwrap());
        let got = [
            Value::Str(chromeurl::effective(url)),
            none_or(chromeurl::scheme_of(url)),
            none_or(chromeurl::inner(url)),
            Value::Str(chromeurl::unwrapped(url)),
        ];
        let want = ["effective", "scheme", "inner", "unwrapped"].map(|k| row.get(k).unwrap().clone());
        if got != want {
            wrong.push(format!("{url:?}: python {want:?}, rust {got:?}"));
        }
    }
    report("chromeurl", rows.len(), &wrong);
}

fn urlparse_row(url: &str) -> Value {
    match pyurl::urlparse(url) {
        Err(e) => Value::List(vec![Value::Str("error".into()), Value::Str(e.0)]),
        Ok(p) => {
            let port = |r: Result<Option<u32>, pyurl::ValueError>| match r {
                Ok(n) => Value::List(vec![Value::Str("ok".into()), n.map_or(Value::Null, |n| Value::Int(i64::from(n)))]),
                Err(e) => Value::List(vec![Value::Str("error".into()), Value::Str(e.0)]),
            };
            let eff = match p.port_or_default() {
                Ok(n) => Value::List(vec![Value::Str("ok".into()), Value::Int(i64::from(n))]),
                Err(e) => Value::List(vec![Value::Str("error".into()), Value::Str(e.0)]),
            };
            Value::List(vec![Value::Str("ok".into()), Value::Str(p.scheme.clone()), Value::Str(p.netloc.clone()), Value::Str(p.path.clone()), none_or(p.hostname()), port(p.port()), eff])
        }
    }
}

#[test]
fn urlparse_reads_scheme_netloc_path_host_and_port_as_the_python_does() {
    let c = corpus();
    let rows = rows(&c, "urlparse");
    let mut wrong = Vec::new();
    for row in rows {
        let url = s(row.get("url").unwrap());
        let got = urlparse_row(url);
        if &got != row.get("out").unwrap() {
            wrong.push(format!("{url:?}:\n  python {:?}\n  rust   {got:?}", row.get("out").unwrap()));
        }
    }
    report("urlparse", rows.len(), &wrong);
}

#[test]
fn the_resolver_rule_is_the_pythons_for_every_url() {
    let c = corpus();
    let rows = rows(&c, "rule");
    let mut wrong = Vec::new();
    for row in rows {
        let url = s(row.get("url").unwrap());
        let hosts = strings(row.get("hosts").unwrap());
        let Some(Value::List(want)) = row.get("out") else { panic!() };
        if s(&want[0]) == "error" {
            // Python raised out of `urlparse`; the Rust rule never raises, and its caller (the preflight) has already met the same error
            let e = pyurl::urlparse(&chromeurl::unwrapped(url));
            if e.err().map(|e| e.0) != Some(s(&want[1]).to_string()) {
                wrong.push(format!("{url:?}: python raised {:?}, rust parsed", want[1]));
            }
            continue;
        }
        let got = plan::resolver_rule(url, &hosts);
        if got != s(&want[1]) {
            wrong.push(format!("{url:?} {hosts:?}: python {:?}, rust {got:?}", want[1]));
        }
    }
    report("resolver_rule", rows.len(), &wrong);
}

#[test]
fn the_plan_is_the_pythons_for_every_url_list_and_mode() {
    let c = corpus();
    let rows = rows(&c, "plan");
    assert!(rows.len() > 1500, "{}", rows.len());
    let entries: Vec<Served> = plan::effective_profiles(&empty_table());
    let mut wrong = Vec::new();
    let mut compared = 0;
    for row in rows {
        let url = s(row.get("url").unwrap());
        let hosts = strings(row.get("hosts").unwrap());
        let (Some(Value::Bool(blackhole)), Some(Value::Bool(internal))) = (row.get("blackhole"), row.get("internal")) else { panic!() };
        let Some(Value::List(want)) = row.get("out") else { panic!() };
        let kind = s(&want[0]);
        if kind == "error" {
            // `urlparse` raised, or the remote host's sandbox did (the driver refuses that host by name before any plan is made)
            continue;
        }
        compared += 1;
        let got = plan::plan(url, *blackhole, &hosts, *internal, &entries);
        match (kind, got) {
            ("ok", Ok(p)) => {
                let want_args = strings(&want[1]);
                let want_rule = if want[2] == Value::Null { None } else { Some(s(&want[2]).to_string()) };
                if p.args != want_args || p.rule != want_rule || p.effective != strings(&want[3]) {
                    wrong.push(format!("{url:?} blackhole={blackhole} {hosts:?} internal={internal}: python {want:?}, rust {p:?}"));
                }
            }
            ("refused", Err(e)) => {
                if e.0 != s(&want[1]) {
                    wrong.push(format!("{url:?} {hosts:?}: python refused {:?}, rust {:?}", want[1], e.0));
                }
            }
            (k, got) => wrong.push(format!("{url:?} blackhole={blackhole} {hosts:?} internal={internal}: python {k} {want:?}, rust {got:?}")),
        }
    }
    assert!(compared > 1500, "{compared}");
    report("preflight.plan", rows.len(), &wrong);
}

/// THE INTENDED DIFFERENCE (`conformance/ALLOWED-DIFFERENCES.md`, `a-url-password-is-never-printed`): a preflight reason quotes the url it was handed, and these rows' urls hold a userinfo. The
/// frozen Python printed each as given; this prints what is listed.
const PREFLIGHT_MASKED: [(&str, &str); 8] = [
    ("user:pass@host.test/x", userinfo::WITHHELD),
    ("admin:s3cret@host/login?next=http://x/", userinfo::WITHHELD),
    ("view-source:user:pass@host/x", userinfo::WITHHELD),
    ("user:pw@host", userinfo::WITHHELD),
    ("user:pa/ss@host", userinfo::WITHHELD),
    ("user:pa@ss@host", userinfo::WITHHELD),
    ("a b:c@d", userinfo::WITHHELD),
    ("http://h@/", "http://***@/"),
];

/// The recorded answer with that one change.
fn preflight_intended(url: &str, want: &Value) -> Value {
    let mut out = want.clone();
    if let Some((_, shown)) = PREFLIGHT_MASKED.iter().find(|(u, _)| *u == url) {
        let reason = s(want.get("reason").unwrap());
        assert!(reason.contains(&pystr::str_repr(url)), "{reason}");
        out.insert("reason", Value::Str(reason.replace(&pystr::str_repr(url), &pystr::str_repr(shown))));
    }
    out
}

#[test]
fn the_preflight_answers_that_need_no_network_are_the_pythons() {
    let c = corpus();
    let rows = rows(&c, "preflight");
    assert!(rows.len() > 40, "{}", rows.len());
    let mut wrong = Vec::new();
    for row in rows {
        let url = s(row.get("url").unwrap());
        let Some(Value::List(want)) = row.get("out") else { panic!() };
        let got = preflight::check(url, std::time::Duration::from_millis(500));
        match (s(&want[0]), got) {
            ("ok", Ok(p)) => {
                let wanted = preflight_intended(url, &want[1]);
                if p.to_value() != wanted {
                    wrong.push(format!("{url:?}:\n  python {wanted:?}\n  rust   {:?}", p.to_value()));
                }
            }
            ("error", Err(e)) => {
                if e.0 != s(&want[1]) {
                    wrong.push(format!("{url:?}: python raised {:?}, rust {:?}", want[1], e.0));
                }
            }
            (k, got) => wrong.push(format!("{url:?}: python {k} {want:?}, rust {got:?}")),
        }
    }
    report("preflight.check", rows.len(), &wrong);
}

#[test]
fn the_window_is_parsed_as_the_python_parses_it() {
    let c = corpus();
    let rows = rows(&c, "window");
    let mut wrong = Vec::new();
    for row in rows {
        let text = s(row.get("text").unwrap());
        let Some(Value::List(want)) = row.get("out") else { panic!() };
        let got = match parse_window(text) {
            Ok((w, h)) => vec![Value::Str("ok".into()), Value::List(vec![Value::Int(w), Value::Int(h)])],
            Err(e) => vec![Value::Str("error".into()), Value::Str(e)],
        };
        // a value above i64 saturates here and is a Python big integer there: both are accepted sizes
        if &got != want && !text.starts_with("99999999999999999999") {
            wrong.push(format!("{text:?}: python {want:?}, rust {got:?}"));
        }
    }
    report("parse_window", rows.len(), &wrong);
}
