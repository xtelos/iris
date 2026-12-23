//! P8-45 stage 3: the `still` step key (`iris_ritual::stills`, `film_timeline::record_still` and `still_row`, `write_take::store_stills`), held against the frozen Python over
//! `tests/data/stills-differential.json` (rendered by `tests/stills_port.py` from `iris/stills.py` and `iris/recorder.py`, and held fresh by `tests/test_stills_port.py`).
//!
//! * `strings`, `asks`, `file_names`, `clips`, `ratios`, `timeouts`: the pure functions over values that are and are not what they say;
//! * `still_rows`: the `still` and `still_reason` of a step row over records of every shape;
//! * `takes`: the REAL `_Stamps.take_still` against a script: the same things asked, in the same order, with the same bounds (the clock moves a quarter of a second at each answer, so each bound is a function of what was asked), and the
//!   same record kept;
//! * `stores`: the REAL `_store_stills` over a private artifact root: the files written, the earlier take's removed and left, the rows nulled and the block returned.
//!
//! No browser: the page is a script. What Chrome DOES with a clip is held by `film_take_real.rs` (a take whose stills are written, read back and judged by both validators) and by the `stills`
//! cases of P8-45, whose PNG hashes are Exact.

use std::collections::HashMap;
use std::path::Path;

use iris_ritual::act::{Drive, Raise, R};
use iris_ritual::film_timeline::{record_still, still_row, StillRec};
use iris_ritual::graduation::sha256_hex;
use iris_ritual::stills;
use iris_ritual::take::Budget;
use iris_ritual::write_take::store_stills;
use iris_script::pyjson;
use iris_state::outpath::Door;
use iris_verdict::Value;

fn corpus() -> Value {
    pyjson::loads(include_bytes!("data/stills-differential.json")).expect("the corpus parses")
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        other => panic!("{key}: {other:?}"),
    }
}

/// The corpus spells a non-finite float as `{"$float": "nan" | "inf" | "-inf"}`.
fn decode(v: &Value) -> Value {
    match v {
        Value::Dict(items) if items.len() == 1 && v.get("$float").is_some() => match v.get("$float").and_then(Value::as_str) {
            Some("nan") => Value::Float(f64::NAN),
            Some("inf") => Value::Float(f64::INFINITY),
            Some("-inf") => Value::Float(f64::NEG_INFINITY),
            other => panic!("a float tag {other:?}"),
        },
        Value::List(l) => Value::List(l.iter().map(decode).collect()),
        Value::Dict(items) => Value::dict(items.iter().map(|(k, x)| (k.clone(), decode(x))).collect()),
        other => other.clone(),
    }
}

fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("no {key} in {v:?}"))
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    get(v, key).as_str().unwrap_or_else(|| panic!("{key} is not a string in {v:?}"))
}

fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

fn opt_str(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

fn b64(text: &str) -> Vec<u8> {
    stills::b64_strict(text).unwrap_or_else(|| panic!("the corpus holds bad base64: {text}"))
}

// ---------------------------------------------------------------------------------------------------------------- strings and pure functions

#[test]
fn the_strings_and_the_numbers_are_the_frozen_modules() {
    let c = corpus();
    let s = get(&c, "strings");
    assert_eq!(str_of(s, "HELD_WHY"), stills::HELD_WHY);
    assert_eq!(str_of(s, "DERIVED_FROM"), stills::DERIVED_FROM);
    let n = get(s, "numbers");
    assert_eq!(*get(n, "SCALES"), Value::List(stills::SCALES.iter().map(|x| Value::Int(*x)).collect()));
    assert_eq!(*get(n, "DEFAULT_SCALE"), Value::Int(stills::DEFAULT_SCALE));
    assert_eq!(*get(n, "PIXELS_MAX"), Value::Int(stills::PIXELS_MAX as i64));
    assert_eq!(num(get(n, "DPR_MAX")), Some(stills::DPR_MAX));
    assert_eq!(*get(n, "PNG_BYTES_MAX"), Value::Int(stills::PNG_BYTES_MAX as i64));
    assert_eq!(*get(n, "TAKE_BYTES_MAX"), Value::Int(stills::TAKE_BYTES_MAX as i64));
    assert_eq!(*get(n, "COUNT_MAX"), Value::Int(stills::COUNT_MAX as i64));
    assert_eq!(str_of(n, "DIR_SUFFIX"), stills::DIR_SUFFIX);
    assert_eq!(num(get(n, "CALL_TIMEOUT_MAX")), Some(stills::CALL_TIMEOUT_MAX));
    assert_eq!(num(get(n, "CALL_TIMEOUT_MIN")), Some(stills::CALL_TIMEOUT_MIN));
    assert_eq!(*get(n, "SECRET_NODES_MAX"), Value::Int(stills::SECRET_NODES_MAX));
    let probe = stills::secret_expr();
    let want = get(s, "secret_expr");
    assert_eq!((sha256_hex(probe.as_bytes()), probe.len() as i64), (str_of(want, "sha256").to_string(), match get(want, "len") {
        Value::Int(i) => *i,
        other => panic!("{other:?}"),
    }), "the credential probe is the frozen one, byte for byte");
    // the sentence a probe that could not tell says: the template's one hole is the reason
    assert!(str_of(s, "CANNOT_TELL").contains("%s"));
}

#[test]
fn ask_and_file_name_and_the_directory_are_the_frozen_functions() {
    let c = corpus();
    let mut asks = 0;
    for row in list(&c, "asks") {
        let value = decode(get(row, "value"));
        let want = match get(row, "got") {
            Value::Int(i) => Some(*i),
            Value::Null => None,
            other => panic!("{other:?}"),
        };
        assert_eq!(stills::ask(&value), want, "ask({value:?})");
        asks += 1;
    }
    assert!(asks > 20);
    let mut named = 0;
    for row in list(&c, "file_names") {
        let n = match get(row, "n") {
            Value::Int(n) => *n,
            _ => continue,   // a position that is not an int is the Python's `0`; the Rust is handed ints only
        };
        let ident = match get(row, "ident") {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        };
        assert_eq!(stills::file_name(n, ident), str_of(row, "got"), "file_name({n}, {ident:?})");
        named += 1;
    }
    assert!(named > 20);
    assert_eq!(stills::dir_name("film.mp4"), "film.mp4.stills");
}

#[test]
fn clip_problem_is_the_frozen_function_over_the_grid() {
    let c = corpus();
    let (mut refused, mut ok) = (0, 0);
    for row in list(&c, "clips") {
        let (Value::Int(w), Value::Int(h), Value::Int(scale)) = (get(row, "w"), get(row, "h"), get(row, "scale")) else { continue };
        let dpr = num(get(row, "dpr")).unwrap();
        let got = stills::clip_problem(*w, *h, *scale, dpr);
        assert_eq!(got.as_deref(), get(row, "got").as_str(), "clip_problem({w}, {h}, {scale}, {dpr})");
        if got.is_some() {
            refused += 1;
        } else {
            ok += 1;
        }
    }
    assert!(refused > 100 && ok > 50, "{refused} refused, {ok} ok");
}

#[test]
fn ratio_of_and_call_timeout_are_the_frozen_functions() {
    let c = corpus();
    let (mut ratios, mut said) = (0, 0);
    for row in list(&c, "ratios") {
        let metrics = decode(get(row, "metrics"));
        let got = stills::ratio_of(&metrics);
        assert_eq!(got, num(get(row, "got")), "ratio_of({metrics:?})");
        ratios += 1;
        said += usize::from(got.is_some());
    }
    assert!(ratios > 30 && said > 5, "{ratios} ratios, {said} said");
    for row in list(&c, "timeouts") {
        let left = decode(get(row, "left"));
        let arg = num(&left);
        assert_eq!(Some(stills::call_timeout(arg)), num(get(row, "got")), "call_timeout({left:?})");
    }
}

// ---------------------------------------------------------------------------------------------------------------- the timeline's row

fn rec_of(v: &Value) -> StillRec {
    let int = |k: &str| match get(v, k) {
        Value::Int(i) => Some(*i),
        _ => None,
    };
    let held = !matches!(get(v, "png"), Value::Null);
    StillRec {
        png: None,
        taken: held && get(v, "png") != &Value::Bool(false),
        reason: opt_str(get(v, "reason")),
        scale_asked: int("scale_asked").unwrap_or(0),
        width: int("width"),
        height: int("height"),
        dpr: num(get(v, "dpr")),
        bytes: int("bytes"),
        sha256: opt_str(get(v, "sha256")),
        seconds: num(get(v, "seconds")),
    }
}

#[test]
fn the_still_and_its_reason_of_a_step_row_are_the_frozen_ones() {
    let c = corpus();
    let (mut pictures, mut reasons) = (0, 0);
    for row in list(&c, "still_rows") {
        let label = str_of(row, "label");
        let asked = match get(row, "asked") {
            Value::Int(0) | Value::Null => None,
            Value::Int(i) => Some(*i),
            other => panic!("{other:?}"),
        };
        let n = match get(row, "n") {
            Value::Int(n) => *n,
            other => panic!("{other:?}"),
        };
        let rec = match get(row, "rec") {
            Value::Null => None,
            r => Some(rec_of(r)),
        };
        // the corpus keeps the record's `png` as `true` (held) or `null`; an EMPTY held picture is the Python's falsy `b""`, which the row reads as no picture
        let rec = rec.map(|mut r| {
            if label == "record-with-empty-bytes" {
                r.taken = false;
            }
            r
        });
        let mut banked: HashMap<(i64, String), f64> = HashMap::new();
        if let Some(ms) = num(get(row, "banked_ms")) {
            banked.insert((n, "still".to_string()), ms);
        }
        let frame = match get(row, "frame") {
            Value::List(l) => match (&l[0], &l[1]) {
                (Value::Int(w), Value::Int(h)) => Some((*w, *h)),
                other => panic!("{other:?}"),
            },
            _ => None,
        };
        let (still, reason) = still_row(asked, rec.as_ref(), &banked, n, get(row, "ran") == &Value::Bool(true), frame);
        assert_eq!(still, decode(get(row, "still")), "{label}: the still");
        assert_eq!(reason, get(row, "reason").as_str().map_or(Value::Null, |r| Value::Str(r.to_string())), "{label}: the reason");
        pictures += usize::from(still != Value::Null);
        reasons += usize::from(reason != Value::Null);
    }
    assert!(pictures >= 6 && reasons >= 6, "{pictures} pictures, {reasons} reasons");
}

// ---------------------------------------------------------------------------------------------------------------- the take, over a script

/// What the world's `probe` and the browser's `call` answered, in order, and what they were asked; the clock moves a quarter of a second at each answer.
struct Script {
    answers: Vec<Value>,
    asked: Vec<Value>,
    secret: String,
    now: f64,
}

impl Script {
    fn next(&mut self, record: Vec<(String, Value)>) -> R<Value> {
        self.asked.push(Value::dict(record));
        assert!(!self.answers.is_empty(), "the script ran out: {:?}", self.asked);
        let answer = self.answers.remove(0);
        self.now += 0.25;
        match answer.get("$raises").and_then(Value::as_str) {
            Some(kind) if matches!(answer, Value::Dict(ref items) if items.len() == 1) => Err(match kind {
                "dialog" => Raise::Dialog { dialog: Value::dict(vec![("type".into(), Value::Str("alert".into())), ("message".into(), Value::Str("hi".into()))]), receipt: None },
                "timeout" => Raise::Browser { timeout: true, message: "slow".to_string() },
                "keyerror" => Raise::Other { class: "KeyError", message: "'x'".to_string() },
                _ => Raise::browser("boom"),
            }),
            _ => Ok(answer),
        }
    }
}

impl Drive for Script {
    fn call(&mut self, method: &str, params: Option<Value>, timeout: Option<f64>, _kw: &[(&str, Value)]) -> R<Value> {
        let record = vec![
            ("op".to_string(), Value::Str("call".to_string())),
            ("method".to_string(), Value::Str(method.to_string())),
            ("params".to_string(), params.unwrap_or(Value::Null)),
            ("timeout".to_string(), timeout.map_or(Value::Null, Value::Float)),
        ];
        self.next(record)
    }
    fn probe(&mut self, expression: &str, timeout: f64, main: bool) -> R<Value> {
        assert!(!main, "a still's probe is made in the isolated world (P6-13)");
        let shown = if expression == self.secret { "<SECRET>" } else { expression };
        let record = vec![("op".to_string(), Value::Str("probe".to_string())), ("expression".to_string(), Value::Str(shown.to_string())), ("timeout".to_string(), Value::Float(timeout))];
        self.next(record)
    }
    fn resolve_node(&mut self, _backend_node_id: i64, _timeout: f64, _main: bool) -> R<Value> {
        panic!("a still resolves no node")
    }
    fn pump(&mut self, _seconds: f64, _stop_when: bool, _buffer: bool) -> R<()> {
        Ok(())
    }
    fn binding_calls(&mut self, _name: &str) -> Vec<String> {
        vec![]
    }
    fn held_input(&self) -> Option<Value> {
        None
    }
    fn set_held_input(&mut self, _record: Option<Value>) {}
    fn target_id(&self) -> Option<String> {
        None
    }
    fn pending_dialog(&self) -> Option<Value> {
        None
    }
    fn monotonic(&mut self) -> f64 {
        self.now
    }
    fn time(&mut self) -> f64 {
        0.0
    }
    fn sleep(&mut self, _seconds: f64) {}
    fn urandom(&mut self, n: usize) -> Vec<u8> {
        vec![0; n]
    }
}

#[test]
fn take_still_asks_the_frozen_things_in_order_with_the_same_bounds_and_keeps_the_same_record() {
    let c = corpus();
    let takes = list(&c, "takes");
    assert!(takes.len() > 50);
    let (mut pictures, mut reasons) = (0, 0);
    for t in takes {
        let label = str_of(t, "label");
        let answers: Vec<Value> = list(t, "answers").iter().map(decode).collect();
        let mut script = Script { answers, asked: vec![], secret: stills::secret_expr(), now: 0.0 };
        let left = num(get(t, "left")).unwrap();
        let base = left - 120.0;
        let budget = Budget::new(base);
        let scale = match get(t, "scale") {
            Value::Int(i) => *i,
            other => panic!("{other:?}"),
        };
        let frame = match get(t, "frame") {
            Value::List(l) => match (&l[0], &l[1]) {
                (Value::Int(w), Value::Int(h)) => (*w, *h),
                other => panic!("{other:?}"),
            },
            _ => (0, 0),
        };
        let mut book: HashMap<i64, StillRec> = HashMap::new();
        let prior = match get(t, "prior") {
            Value::Int(i) => *i,
            other => panic!("{other:?}"),
        };
        for i in 0..prior {
            book.insert(100 + i, StillRec { taken: true, png: Some(vec![b'x']), ..StillRec::default() });
        }
        let mut still_bytes = match get(t, "still_bytes") {
            Value::Int(i) => *i as usize,
            other => panic!("{other:?}"),
        };
        let off = opt_str(get(t, "off"));
        let shielded = get(t, "shielded") == &Value::Bool(true);
        let mut stamps = 0_i64;
        record_still(&mut book, &mut still_bytes, off.as_deref(), shielded, frame, &mut script, &budget, 5, scale, &mut || stamps += 1);
        assert_eq!(Value::List(script.asked.clone()), decode(get(t, "asked")), "{label}: what the page and the browser were asked");
        assert_eq!(stamps, match get(t, "stamps") {
            Value::Int(i) => *i,
            other => panic!("{other:?}"),
        }, "{label}: the `still` stamps sent to the compositor");
        assert_eq!(script.answers.len() as i64, match get(t, "left_over") {
            Value::Int(i) => *i,
            other => panic!("{other:?}"),
        }, "{label}: answers left unread");
        let rec = book.get(&5).unwrap_or_else(|| panic!("{label}: no record of step 5"));
        let want = decode(get(t, "rec"));
        let png = match want.get("png") {
            Some(p @ Value::Dict(_)) => Some((p.get("len").cloned(), str_of(p, "sha256").to_string())),
            _ => None,
        };
        match (&rec.png, &png) {
            (Some(bytes), Some((len, sha))) => {
                assert_eq!(Some(&Value::Int(bytes.len() as i64)), len.as_ref(), "{label}: the picture's length");
                assert_eq!(&sha256_hex(bytes), sha, "{label}: the picture's hash");
                pictures += 1;
            }
            (None, None) => reasons += 1,
            other => panic!("{label}: a picture where there should be none, or none where there should be one: {:?}", other.0.is_some()),
        }
        let int = |v: Option<i64>| v.map_or(Value::Null, Value::Int);
        let got = Value::dict(vec![
            ("reason".into(), rec.reason.as_deref().map_or(Value::Null, |r| Value::Str(r.to_string()))),
            ("scale_asked".into(), Value::Int(rec.scale_asked)),
            ("width".into(), int(rec.width)),
            ("height".into(), int(rec.height)),
            ("dpr".into(), rec.dpr.map_or(Value::Null, Value::Float)),
            ("bytes".into(), int(rec.bytes)),
            ("sha256".into(), rec.sha256.as_deref().map_or(Value::Null, |h| Value::Str(h.to_string()))),
            ("seconds".into(), rec.seconds.map_or(Value::Null, Value::Float)),
        ]);
        let mut want_rest = want.clone();
        want_rest.remove("png");
        assert_eq!(got, want_rest, "{label}: the record");
        assert_eq!(Value::Int(still_bytes as i64), *get(t, "after_bytes"), "{label}: the bytes the take holds");
        assert_eq!(budget.at() - base, num(get(t, "charged")).unwrap(), "{label}: the time charged to direction");
    }
    assert!(pictures >= 10 && reasons >= 40, "{pictures} pictures, {reasons} reasons");
}

// ---------------------------------------------------------------------------------------------------------------- the files

fn subst(v: &Value, root: &str) -> Value {
    match v {
        Value::Str(s) => Value::Str(s.replace(root, "<R>")),
        Value::List(l) => Value::List(l.iter().map(|x| subst(x, root)).collect()),
        Value::Dict(items) => Value::dict(items.iter().map(|(k, x)| (k.clone(), subst(x, root))).collect()),
        other => other.clone(),
    }
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Option<String>)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let rel = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            out.push((rel, None));
            walk(root, &path, out);
        } else {
            out.push((rel, Some(sha256_hex(&std::fs::read(&path).unwrap()))));
        }
    }
}

#[test]
fn store_stills_writes_removes_and_leaves_what_the_frozen_function_does() {
    let c = corpus();
    let stores = list(&c, "stores");
    assert!(stores.len() > 20);
    let (mut written, mut removed, mut nulled) = (0, 0, 0);
    for case in stores {
        let label = str_of(case, "label");
        let sc = get(case, "scenario");
        let root = std::env::temp_dir().join(format!("iris-stills-diff-{}-{}", std::process::id(), label.replace(' ', "-")));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let root_s = root.to_string_lossy().into_owned();
        if let Value::Dict(files) = get(sc, "files") {
            for (rel, content) in files {
                let full = root.join(rel);
                std::fs::create_dir_all(full.parent().unwrap()).unwrap();
                std::fs::write(&full, b64(content.as_str().unwrap())).unwrap();
            }
        }
        let mut timeline = Value::dict(vec![("steps".into(), decode(get(sc, "steps")))]);
        let mut shots: HashMap<i64, StillRec> = HashMap::new();
        if let Value::Dict(items) = get(sc, "shots") {
            for (n, v) in items {
                shots.insert(n.parse().unwrap(), StillRec { png: Some(b64(v.as_str().unwrap())), taken: true, ..StillRec::default() });
            }
        }
        let kept = get(sc, "kept").as_str().map(|k| format!("{root_s}/{k}"));
        let refuse = opt_str(get(sc, "refuse"));
        let mut env: HashMap<String, String> = HashMap::new();
        env.insert("IRIS_ARTIFACT_ROOT".to_string(), root_s.clone());
        let door = Door::new(&env);
        let (dir, block) = store_stills(&door, kept.as_deref(), &mut timeline, &mut shots, get(sc, "outside_root") == &Value::Bool(true), refuse.as_deref());
        let freed = shots.values().all(|r| r.png.is_none());
        let got = Value::dict(vec![
            ("dir".into(), dir.map_or(Value::Null, Value::Str)),
            ("block".into(), block.clone()),
            ("timeline".into(), timeline),
            ("freed".into(), Value::Bool(freed)),
        ]);
        assert_eq!(subst(&got, &root_s), decode(get(case, "got")), "{label}: what it returned and what it left in the timeline");
        let mut tree = Vec::new();
        walk(&root, &root, &mut tree);
        tree.sort();
        let want: Vec<(String, Option<String>)> = match get(case, "tree") {
            Value::Dict(items) => items.iter().map(|(k, v)| (k.clone(), v.as_str().map(str::to_string))).collect(),
            other => panic!("{other:?}"),
        };
        let mut want = want;
        want.sort();
        assert_eq!(tree, want, "{label}: the files under the artifact root");
        if let Value::Dict(_) = &block {
            written += usize::from(block.get("count") != Some(&Value::Int(0)));
            removed += usize::from(block.get("removed_stale") != Some(&Value::List(vec![])));
            nulled += usize::from(block.get("count") == Some(&Value::Int(0)) && block.get("requested") != Some(&Value::Int(0)));
        }
        let _ = std::fs::remove_dir_all(&root);
    }
    assert!(written >= 8 && removed >= 5 && nulled >= 4, "{written} written, {removed} removed, {nulled} nulled");
}
