//! P8-47 stage 2: `iris_media::audio_in` against the frozen `iris/audio_in.py`, over `tests/data/audio-in-differential.json` (rendered by `tests/data/gen_audio_in_differential.py` from the frozen
//! module, which says `python3 tests/data/gen_audio_in_differential.py check` when the file is stale).
//!
//! Each case is a file (its bytes as base64 segments with a repeat count, plus the mutations to apply: a truncation, a byte set, an append) or a door fixture (a symlink, a FIFO, a device, a name
//! with a control character, a file past the cap, ...), and what the frozen `audio_in.judge` did with it: the facts it returned (in the frozen dict's key order), the `AudioRefused` it raised
//! (state, reason, detail) or the exception class it let escape. The Rust builds the same file, judges it, and the two must be equal AS ORDERED JSON, floats by their bits, an int against a
//! float as two things. The corpus also lists every `raise` of the frozen module with the number of cases that reach it; a site no case reaches and the corpus does not name unreachable fails here.

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use iris_media::audio_in::{self, AudioError};
use iris_script::{pyjson, pyrepr};
use iris_verdict::Value;

fn corpus() -> Value {
    pyjson::loads(include_bytes!("data/audio-in-differential.json")).expect("the corpus parses")
}

fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("no {key} in {}", pyrepr::dumps(v).chars().take(200).collect::<String>()))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        other => panic!("{key}: {other:?}"),
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    get(v, key).as_str().unwrap_or_else(|| panic!("{key} is not text"))
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        other => panic!("{other:?}"),
    }
}

fn base64(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            other => panic!("not base64: {other}"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn bytes_of(segments: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in segments {
        let Value::List(pair) = s else { panic!("a segment") };
        let chunk = base64(pair[0].as_str().expect("base64"));
        for _ in 0..int(&pair[1]) {
            out.extend_from_slice(&chunk);
        }
    }
    out
}

fn apply(mut data: Vec<u8>, ops: &[Value]) -> Vec<u8> {
    for op in ops {
        let Value::List(op) = op else { panic!("an op") };
        match op[0].as_str().expect("op name") {
            "trunc" => data.truncate(int(&op[1]) as usize),
            "set" => {
                let at = int(&op[1]) as usize;
                if at < data.len() {
                    data[at] = int(&op[2]) as u8;
                }
            }
            "append" => data.extend(std::iter::repeat_n(int(&op[1]) as u8, int(&op[2]) as usize)),
            other => panic!("op {other}"),
        }
    }
    data
}

/// The first place two values differ, as a path: key ORDER at every depth, an int against a float, floats by their bits.
fn diff(a: &Value, b: &Value, path: &str) -> Option<String> {
    match (a, b) {
        (Value::Float(x), Value::Float(y)) => {
            if x.to_bits() == y.to_bits() { None } else { Some(format!("{path}: {x:?} against {y:?}")) }
        }
        (Value::List(x), Value::List(y)) => {
            if x.len() != y.len() {
                return Some(format!("{path}: a list of {} against {}", x.len(), y.len()));
            }
            x.iter().zip(y).enumerate().find_map(|(i, (p, q))| diff(p, q, &format!("{path}[{i}]")))
        }
        (Value::Dict(x), Value::Dict(y)) => {
            let kx: Vec<&String> = x.iter().map(|(k, _)| k).collect();
            let ky: Vec<&String> = y.iter().map(|(k, _)| k).collect();
            if kx != ky {
                return Some(format!("{path}: keys {kx:?} against {ky:?}"));
            }
            x.iter().zip(y).find_map(|((k, p), (_, q))| diff(p, q, &format!("{path}.{k}")))
        }
        (p, q) => {
            if std::mem::discriminant(p) == std::mem::discriminant(q) && p == q { None } else { Some(format!("{path}: {} against {}", pyrepr::dumps(p), pyrepr::dumps(q))) }
        }
    }
}

/// What the Rust made of a file, in the corpus's outcome shape.
fn observed(result: Result<audio_in::Judged, AudioError>) -> Value {
    match result {
        Ok(j) => Value::dict(vec![("facts".to_string(), j.public())]),
        Err(AudioError::Refused(r)) => Value::dict(vec![(
            "refused".to_string(),
            Value::dict(vec![("state".to_string(), Value::Str(r.state)), ("reason".to_string(), Value::Str(r.reason)), ("detail".to_string(), r.detail)]),
        )]),
        Err(AudioError::Raised(class)) => Value::dict(vec![("raised".to_string(), Value::Str(class))]),
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        let dir = std::env::temp_dir().join(format!("iris-audio-in-differential-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // a directory a case made unreadable is made readable again before the tree goes
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn judge_path(raw: &str) -> Value {
    observed(audio_in::judge(raw))
}

/// The door fixture `kind` in `dir`, and the name `judge` is handed. `good` is the corpus's own `wav-8k-mono-16`.
fn special(kind: &str, name: &str, dir: &Path, good: &[u8]) -> Option<String> {
    let path = dir.join(name);
    let p = path.to_string_lossy().into_owned();
    Some(match kind {
        "good" => {
            std::fs::write(&path, good).unwrap();
            p
        }
        "symlink" => {
            let target = dir.join("real.wav");
            std::fs::write(&target, good).unwrap();
            symlink(&target, &path).unwrap();
            p
        }
        "dangling-symlink" => {
            symlink(dir.join("nowhere.wav"), &path).unwrap();
            p
        }
        "fifo" => {
            let c = std::ffi::CString::new(p.clone()).unwrap();
            // SAFETY: `c` is a NUL-terminated path that outlives the call.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            p
        }
        "directory" => {
            std::fs::create_dir(&path).unwrap();
            p
        }
        "device" => "/dev/null".to_string(),
        "missing" => p,
        "empty" => {
            std::fs::File::create(&path).unwrap();
            p
        }
        "oversize" => {
            std::fs::File::create(&path).unwrap().set_len(audio_in::MAX_AUDIO_BYTES + 1).unwrap();
            p
        }
        "exactly-the-cap-of-zeros" => {
            std::fs::File::create(&path).unwrap().set_len(audio_in::MAX_AUDIO_BYTES).unwrap();
            p
        }
        "dash" => format!("-{name}"),
        "control" => format!("{p}\n"),
        "nul" => format!("{p}\0x"),
        "del" => format!("{p}\x7f"),
        "empty-path" => String::new(),
        "unreadable" => {
            // root reads anything: the corpus was made by a user who could not
            // SAFETY: `geteuid` has no arguments and cannot fail.
            if unsafe { libc::geteuid() } == 0 {
                return None;
            }
            std::fs::write(&path, good).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0)).unwrap();
            p
        }
        "dir-in-path" => {
            std::fs::write(&path, b"x").unwrap();
            format!("{p}/x.wav")
        }
        "long-name" => format!("{}/{}.wav", dir.display(), "a".repeat(300)),
        "printable-escapes" => {
            let odd = dir.join("x\u{202e}y.wav");
            std::fs::write(&odd, b"not audio at all").unwrap();
            odd.to_string_lossy().into_owned()
        }
        other => panic!("a door fixture {other}"),
    })
}

#[test]
fn every_case_of_the_corpus_is_equal() {
    let corpus = corpus();
    let bases = get(&corpus, "bases");
    let outcomes = list(&corpus, "outcomes");
    let scratch = Scratch::new();
    let good = bytes_of(list(get(bases, "wav-8k-mono-16"), "segments"));
    let (mut judged, mut skipped, mut facts, mut refusals, mut raised) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut failures: Vec<String> = Vec::new();
    for case in list(&corpus, "cases") {
        let id = text(case, "id").to_string();
        let want = &outcomes[int(get(case, "o")) as usize];
        let case_dir = scratch.0.join(format!("c{judged}"));
        std::fs::create_dir_all(&case_dir).unwrap();
        let got = if let Some(kind) = case.get("special").and_then(Value::as_str) {
            match special(kind, text(case, "name"), &case_dir, &good) {
                Some(raw) => judge_path(&raw),
                None => {
                    skipped += 1;
                    continue;
                }
            }
        } else {
            let base = get(bases, text(case, "base"));
            let data = apply(bytes_of(list(base, "segments")), list(case, "ops"));
            let path = case_dir.join(text(base, "name"));
            std::fs::write(&path, &data).unwrap();
            judge_path(&path.to_string_lossy())
        };
        match want {
            Value::Dict(items) if items.first().is_some_and(|(k, _)| k == "facts") => facts += 1,
            Value::Dict(items) if items.first().is_some_and(|(k, _)| k == "raised") => raised += 1,
            _ => refusals += 1,
        }
        if let Some(d) = diff(&got, want, "") {
            failures.push(format!("{id}: {d}"));
        }
        let _ = std::fs::remove_dir_all(&case_dir);
        judged += 1;
    }
    assert!(failures.is_empty(), "{} of {judged} cases differ, the first ten:\n{}", failures.len(), failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n"));
    // the corpus is not thin: every kind of outcome is well represented
    assert!(judged >= 2800, "{judged} cases judged");
    assert!(facts >= 200 && refusals >= 1000 && raised >= 1, "facts {facts}, refusals {refusals}, raised {raised}");
    assert!(skipped <= 1, "{skipped} skipped");
}

#[test]
fn the_constants_are_the_frozen_modules() {
    let corpus = corpus();
    let c = get(&corpus, "constants");
    assert_eq!(int(get(c, "MAX_AUDIO_BYTES")), audio_in::MAX_AUDIO_BYTES as i64);
    assert_eq!(int(get(c, "MAX_DECODED_BYTES")) as i128, audio_in::MAX_DECODED_BYTES);
    assert_eq!(int(get(c, "CONTEXT_RATE")), audio_in::CONTEXT_RATE);
    assert_eq!(int(get(c, "MAX_CHANNELS")), audio_in::MAX_CHANNELS);
    assert_eq!(int(get(c, "RATE_MIN")), audio_in::RATE_MIN);
    assert_eq!(int(get(c, "RATE_MAX")), audio_in::RATE_MAX);
    assert_eq!(int(get(c, "MAX_PAGES")), audio_in::MAX_PAGES);
    assert_eq!(int(get(c, "MAX_SEGMENTS")), audio_in::MAX_SEGMENTS);
    assert_eq!(int(get(c, "MAX_FRAMES")), audio_in::MAX_FRAMES);
    assert_eq!(int(get(c, "TAIL_SLACK")), audio_in::TAIL_SLACK);
    assert_eq!(int(get(c, "AAC_MAX_SAMPLES_PER_FRAME")), audio_in::AAC_MAX_SAMPLES_PER_FRAME);
    assert_eq!(int(get(c, "MAX_FLAC_CANDIDATES")), audio_in::MAX_FLAC_CANDIDATES);
    assert_eq!(int(get(c, "ADTS_TAIL_MAX")), audio_in::ADTS_TAIL_MAX);
    assert!(matches!(get(c, "TAIL_SECONDS_PER_BYTE_MP3"), Value::Float(f) if *f == audio_in::TAIL_SECONDS_PER_BYTE_MP3));
    assert!(matches!(get(c, "TAIL_SECONDS_PER_BYTE_ADTS"), Value::Float(f) if *f == audio_in::TAIL_SECONDS_PER_BYTE_ADTS));
}

#[test]
fn every_refusal_site_of_the_frozen_module_is_reached_or_named_unreachable() {
    let corpus = corpus();
    let unreachable: Vec<i64> = list(&corpus, "unreachable").iter().map(|u| int(get(u, "line"))).collect();
    for u in list(&corpus, "unreachable") {
        assert!(text(u, "reason").len() > 30, "an unreachable site names why");
    }
    assert!(unreachable.len() <= 5, "the table of unreachable sites grew: {unreachable:?}");
    let sites = list(&corpus, "sites");
    assert!(sites.len() >= 50, "{} sites listed", sites.len());
    let missing: Vec<String> = sites.iter().filter(|s| int(get(s, "cases")) == 0 && !unreachable.contains(&int(get(s, "line")))).map(|s| format!("line {}: {}", int(get(s, "line")), text(s, "text"))).collect();
    assert!(missing.is_empty(), "no case reaches: {missing:?}");
    // and the unreachable ones really are unreached (a listed site that a case now reaches is a stale entry)
    let stale: Vec<i64> = sites.iter().filter(|s| int(get(s, "cases")) > 0 && unreachable.contains(&int(get(s, "line")))).map(|s| int(get(s, "line"))).collect();
    assert!(stale.is_empty(), "named unreachable and reached: {stale:?}");
}
