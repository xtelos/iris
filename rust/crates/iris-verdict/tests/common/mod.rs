//! Test-only helpers: a small JSON reader (the crate has no dependencies, not even for its tests, so there is no
//! `serde_json` in `Cargo.lock` for the sake of a test) and the contract directory.
#![allow(dead_code)]

use iris_verdict::Value;

/// A parsed JSON document. A number is kept as its source text, so an integer past `i64` and a float's exact digits survive.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(items) => items,
            other => panic!("expected an array, got {other:?}"),
        }
    }

    pub fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected a string, got {other:?}"),
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }

    pub fn as_usize(&self) -> usize {
        match self {
            Json::Num(n) => n.parse().unwrap_or_else(|_| panic!("not a usize: {n}")),
            other => panic!("expected a number, got {other:?}"),
        }
    }

    pub fn as_bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected a bool, got {other:?}"),
        }
    }
}

pub fn parse(text: &str) -> Json {
    let mut p = Parser { b: text.as_bytes(), i: 0 };
    p.ws();
    let v = p.value();
    p.ws();
    assert_eq!(p.i, p.b.len(), "trailing text after the document");
    v
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) {
        assert_eq!(self.b.get(self.i).copied(), Some(c), "expected {:?} at byte {}", c as char, self.i);
        self.i += 1;
    }

    fn value(&mut self) -> Json {
        match self.b[self.i] {
            b'{' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.b[self.i] == b'}' {
                    self.i += 1;
                    return Json::Obj(items);
                }
                loop {
                    self.ws();
                    let k = self.string();
                    self.ws();
                    self.eat(b':');
                    self.ws();
                    let v = self.value();
                    items.push((k, v));
                    self.ws();
                    match self.b[self.i] {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Json::Obj(items);
                        }
                        c => panic!("bad object separator {:?} at {}", c as char, self.i),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.b[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(items);
                }
                loop {
                    self.ws();
                    items.push(self.value());
                    self.ws();
                    match self.b[self.i] {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Json::Arr(items);
                        }
                        c => panic!("bad array separator {:?} at {}", c as char, self.i),
                    }
                }
            }
            b'"' => Json::Str(self.string()),
            b't' => {
                self.i += 4;
                Json::Bool(true)
            }
            b'f' => {
                self.i += 5;
                Json::Bool(false)
            }
            b'n' => {
                self.i += 4;
                Json::Null
            }
            _ => {
                let start = self.i;
                while self.i < self.b.len() && matches!(self.b[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    self.i += 1;
                }
                assert!(self.i > start, "unexpected byte {:?} at {}", self.b[self.i] as char, self.i);
                Json::Num(String::from_utf8(self.b[start..self.i].to_vec()).unwrap())
            }
        }
    }

    fn hex4(&mut self) -> u32 {
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).unwrap();
        self.i += 4;
        u32::from_str_radix(s, 16).unwrap()
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.b[self.i] != b'"' && self.b[self.i] != b'\\' {
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.b[start..self.i]).expect("the corpus is UTF-8"));
            if self.b[self.i] == b'"' {
                self.i += 1;
                return out;
            }
            self.i += 1;
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{8}'),
                b'f' => out.push('\u{c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let hi = self.hex4();
                    let cp = if (0xD800..0xDC00).contains(&hi) {
                        assert_eq!(&self.b[self.i..self.i + 2], b"\\u", "a lone surrogate in the corpus");
                        self.i += 2;
                        let lo = self.hex4();
                        0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                    } else {
                        hi
                    };
                    out.push(char::from_u32(cp).expect("a lone surrogate in the corpus"));
                }
                other => panic!("bad escape \\{}", other as char),
            }
        }
    }
}

/// A plain JSON document as a `Value`: an integer lexeme is an int (`BigInt` past `i64`), anything with a point or an
/// exponent is a float, exactly as Python's `json.loads` reads it.
pub fn to_value(j: &Json) -> Value {
    match j {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Num(n) => {
            if n.contains(['.', 'e', 'E']) {
                Value::Float(n.parse().expect("a float"))
            } else {
                Value::int_from_decimal(n).expect("an integer")
            }
        }
        Json::Str(s) => Value::Str(s.clone()),
        Json::Arr(items) => Value::List(items.iter().map(to_value).collect()),
        Json::Obj(items) => Value::dict(items.iter().map(|(k, v)| (k.clone(), to_value(v))).collect()),
    }
}

/// The corpus codec's tagged value (`tests/verdict_corpus.py: enc`): `"i<digits>"`, `"f<repr>"`, `"s<text>"`,
/// `"p+<n>"`, null, bool, an array, an object.
pub fn tagged(j: &Json) -> Value {
    match j {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Arr(items) => Value::List(items.iter().map(tagged).collect()),
        Json::Obj(items) => Value::dict(items.iter().map(|(k, v)| (k.clone(), tagged(v))).collect()),
        Json::Num(n) => panic!("an untagged number {n} in a tagged value"),
        Json::Str(s) => {
            let (tag, rest) = s.split_at(1);
            match tag {
                "i" => Value::int_from_decimal(rest).unwrap_or_else(|| panic!("bad int {s}")),
                "f" => Value::Float(rest.parse().unwrap_or_else(|_| panic!("bad float {s}"))),
                "s" => Value::Str(rest.to_string()),
                "p" => {
                    let digits = format!("1{}", "0".repeat(rest[1..].parse().unwrap()));
                    Value::int_from_decimal(&if rest.starts_with('-') { format!("-{digits}") } else { digits }).unwrap()
                }
                other => panic!("unknown tag {other:?}"),
            }
        }
    }
}

pub fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

pub fn corpus() -> Json {
    parse(&read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/differential.json")))
}

/// `conformance/contract/` of the checkout this crate sits in (the gate judges an archive copy, so the path is relative).
pub fn contract(name: &str) -> Json {
    parse(&read(&format!("{}/../../../conformance/contract/{name}", env!("CARGO_MANIFEST_DIR"))))
}

/// Collect at most `LIMIT` mismatches, then fail with every count: a differential that stops at the first difference
/// hides how many there are.
pub struct Diffs {
    pub what: &'static str,
    pub checked: usize,
    pub failed: usize,
    pub shown: Vec<String>,
}

impl Diffs {
    pub fn new(what: &'static str) -> Diffs {
        Diffs { what, checked: 0, failed: 0, shown: Vec::new() }
    }

    pub fn check(&mut self, ok: bool, describe: impl FnOnce() -> String) {
        self.checked += 1;
        if !ok {
            self.failed += 1;
            if self.shown.len() < 12 {
                self.shown.push(describe());
            }
        }
    }

    pub fn finish(self) {
        assert!(self.checked > 0, "{}: nothing was checked", self.what);
        assert!(
            self.failed == 0,
            "{}: {} of {} differ from the frozen Python. First {}:\n{}",
            self.what,
            self.failed,
            self.checked,
            self.shown.len(),
            self.shown.join("\n")
        );
        eprintln!("{}: {} checked, 0 differ", self.what, self.checked);
    }
}
