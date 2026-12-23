//! `iris-cdp-gen`: writes `iris-cdp`'s generated CDP types from the pinned protocol files (P8-19, SPEC C-8).
//!
//! Input: `crates/iris-cdp/protocol/browser_protocol.json` and `js_protocol.json` (checked against the SHA-256 in `PIN.json`)
//! and `used.txt`, the `Domain.name` of every command and event iris speaks. Output: ONE Rust file, `crates/iris-cdp/src/generated.rs`,
//! holding only those commands and events and the types they reach (117 of the protocol's 616 types, by P8-02's count), so the file
//! stays small enough to read and the types change only when the pin does. It is checked in and not built by `build.rs`: a build
//! script would put a protocol-reading step on every build for no gain, and `bin/gate`'s tree guard already makes a checked-in file
//! the easy shape.
//!
//! The output is a pure function of the inputs (sorted everywhere, no timestamp), and `iris-cdp/tests/protocol_pin.rs` regenerates
//! it and compares byte for byte, so an edited protocol file, an edited `used.txt` or a hand edit of `generated.rs` is red.
//!
//! What it emits, per used name `Domain.name`:
//!
//! * a command: a params struct `Name` and a returns struct `NameReturns`, `impl Command for Name`;
//! * an event: a struct `NameEvent`, `impl EventType`, and a variant of the `Event` enum `decode_event` returns;
//! * each reached type: a struct (`to_value`, `from_value`), an enum with an `Other(String)` variant (an unknown value is kept, never
//!   rounded to a known one) or a `type X = ...;` alias for a primitive.
//!
//! An inline `enum` on a parameter is a `String` (its allowed values are in the doc comment). A property typed `any` or a bare
//! `object` is a `Value`. A required field that is absent from an answer is a `DecodeError` naming it: a typed decode that guessed
//! a default would be the false green this crate exists to refuse.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use iris_state::json;
use iris_verdict::Value;

pub mod sha256;

/// A protocol type as a property or parameter declares it.
#[derive(Clone, Debug, PartialEq)]
enum Ty {
    Str,
    Int,
    Num,
    Bool,
    Any,
    List(Box<Ty>),
    Ref(String, String),
}

#[derive(Clone, Debug)]
struct Prop {
    name: String,
    optional: bool,
    ty: Ty,
    /// The allowed values of an inline enum, for the doc comment.
    inline_enum: Vec<String>,
}

#[derive(Clone, Debug)]
enum Kind {
    Alias(Ty),
    Enum(Vec<String>),
    Struct(Vec<Prop>),
}

#[derive(Clone, Debug)]
struct Method {
    params: Vec<Prop>,
    returns: Vec<Prop>,
}

#[derive(Default)]
struct Protocol {
    types: BTreeMap<(String, String), Kind>,
    commands: BTreeMap<(String, String), Method>,
    events: BTreeMap<(String, String), Vec<Prop>>,
}

fn s<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(items)) => items,
        _ => &[],
    }
}

fn ty_of(domain: &str, spec: &Value) -> Result<(Ty, Vec<String>), String> {
    if let Some(r) = s(spec, "$ref") {
        return Ok(match r.split_once('.') {
            Some((d, n)) => (Ty::Ref(d.to_string(), n.to_string()), vec![]),
            None => (Ty::Ref(domain.to_string(), r.to_string()), vec![]),
        });
    }
    let enums: Vec<String> = list(spec, "enum").iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
    match s(spec, "type") {
        Some("string") => Ok((Ty::Str, enums)),
        Some("integer") => Ok((Ty::Int, vec![])),
        Some("number") => Ok((Ty::Num, vec![])),
        Some("boolean") => Ok((Ty::Bool, vec![])),
        Some("any" | "object") => Ok((Ty::Any, vec![])),
        Some("array") => {
            let items = spec.get("items").ok_or_else(|| "an array with no items".to_string())?;
            let (inner, _) = ty_of(domain, items)?;
            Ok((Ty::List(Box::new(inner)), vec![]))
        }
        other => Err(format!("{domain}: unknown type {other:?}")),
    }
}

fn props(domain: &str, specs: &[Value]) -> Result<Vec<Prop>, String> {
    let mut out = Vec::new();
    for p in specs {
        let name = s(p, "name").ok_or("a property with no name")?.to_string();
        let (ty, inline_enum) = ty_of(domain, p)?;
        out.push(Prop { name, optional: matches!(p.get("optional"), Some(Value::Bool(true))), ty, inline_enum });
    }
    Ok(out)
}

fn parse(texts: &[&str]) -> Result<Protocol, String> {
    let mut out = Protocol::default();
    for text in texts {
        let doc = json::loads(text.as_bytes()).map_err(|e| format!("a protocol file does not parse: {e:?}"))?;
        for d in list(&doc, "domains") {
            let dom = s(d, "domain").ok_or("a domain with no name")?.to_string();
            for t in list(d, "types") {
                let id = s(t, "id").ok_or("a type with no id")?.to_string();
                let kind = if matches!(t.get("properties"), Some(Value::List(_))) {
                    Kind::Struct(props(&dom, list(t, "properties"))?)
                } else if s(t, "type") == Some("string") && t.get("enum").is_some() {
                    Kind::Enum(list(t, "enum").iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                } else {
                    Kind::Alias(ty_of(&dom, t)?.0)
                };
                out.types.insert((dom.clone(), id), kind);
            }
            for c in list(d, "commands") {
                let name = s(c, "name").ok_or("a command with no name")?.to_string();
                out.commands.insert((dom.clone(), name), Method { params: props(&dom, list(c, "parameters"))?, returns: props(&dom, list(c, "returns"))? });
            }
            for e in list(d, "events") {
                let name = s(e, "name").ok_or("an event with no name")?.to_string();
                out.events.insert((dom.clone(), name), props(&dom, list(e, "parameters"))?);
            }
        }
    }
    Ok(out)
}

const KEYWORDS: &[&str] = &[
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod",
    "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while",
    "async", "await", "dyn", "abstract", "become", "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen",
];

/// `frameId` -> `frame_id`, `DOMSnapshot` -> `dom_snapshot`, `isURLBlocked` -> `is_url_blocked`.
fn snake(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            let prev_lower = i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
            let acronym_end = i > 0 && chars[i - 1].is_ascii_uppercase() && chars.get(i + 1).is_some_and(char::is_ascii_lowercase);
            if prev_lower || acronym_end {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else if c.is_ascii_alphanumeric() {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    out
}

fn ident(name: &str) -> String {
    let n = snake(name);
    if KEYWORDS.contains(&n.as_str()) {
        format!("{n}_")
    } else {
        n
    }
}

fn camel(name: &str) -> String {
    let mut out = String::new();
    for part in name.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty()) {
        let mut cs = part.chars();
        if let Some(f) = cs.next() {
            out.push(f.to_ascii_uppercase());
            out.push_str(cs.as_str());
        }
    }
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, 'V');
    }
    out
}

fn upper_first(name: &str) -> String {
    let mut cs = name.chars();
    cs.next().map_or_else(String::new, |f| f.to_ascii_uppercase().to_string() + cs.as_str())
}

fn resolve<'a>(p: &'a Protocol, domain: &str, name: &str) -> Result<&'a Kind, String> {
    p.types.get(&(domain.to_string(), name.to_string())).ok_or_else(|| format!("{domain}.{name} is not a type of the pinned protocol"))
}

/// The Rust type text, from inside the module of `from`.
fn rust_ty(p: &Protocol, from: &str, ty: &Ty) -> Result<String, String> {
    Ok(match ty {
        Ty::Str => "String".to_string(),
        Ty::Int => "i64".to_string(),
        Ty::Num => "f64".to_string(),
        Ty::Bool => "bool".to_string(),
        Ty::Any => "Value".to_string(),
        Ty::List(inner) => format!("Vec<{}>", rust_ty(p, from, inner)?),
        Ty::Ref(d, n) => {
            resolve(p, d, n)?;
            if d == from {
                n.clone()
            } else {
                format!("super::{}::{n}", snake(d))
            }
        }
    })
}

/// The expression that turns `e` (a `&T`) into a `Value`.
fn enc(p: &Protocol, ty: &Ty, e: &str, depth: usize) -> Result<String, String> {
    Ok(match ty {
        Ty::Str => format!("Value::Str({e}.clone())"),
        Ty::Int => format!("Value::Int(*{e})"),
        Ty::Num => format!("Value::Float(*{e})"),
        Ty::Bool => format!("Value::Bool(*{e})"),
        Ty::Any => format!("{e}.clone()"),
        Ty::List(inner) => {
            let x = format!("x{depth}");
            format!("Value::List({e}.iter().map(|{x}| {}).collect())", enc(p, inner, &x, depth + 1)?)
        }
        Ty::Ref(d, n) => match resolve(p, d, n)? {
            Kind::Alias(t) => enc(p, &t.clone(), e, depth)?,
            Kind::Enum(_) | Kind::Struct(_) => format!("{e}.to_value()"),
        },
    })
}

/// The expression (with `?`) that turns `v` (a `&Value`) into the Rust type; `ctx` names the field for the error.
fn dec(p: &Protocol, from: &str, ty: &Ty, v: &str, ctx: &str, depth: usize) -> Result<String, String> {
    Ok(match ty {
        Ty::Str => format!("codec::string({v}, \"{ctx}\")?"),
        Ty::Int => format!("codec::int({v}, \"{ctx}\")?"),
        Ty::Num => format!("codec::num({v}, \"{ctx}\")?"),
        Ty::Bool => format!("codec::boolean({v}, \"{ctx}\")?"),
        Ty::Any => format!("{v}.clone()"),
        Ty::List(inner) => {
            let x = format!("x{depth}");
            format!("codec::list({v}, \"{ctx}\")?.iter().map(|{x}| -> Result<_, DecodeError> {{ Ok({}) }}).collect::<Result<Vec<_>, _>>()?", dec(p, from, inner, &x, ctx, depth + 1)?)
        }
        Ty::Ref(d, n) => match resolve(p, d, n)? {
            Kind::Alias(t) => dec(p, from, &t.clone(), v, ctx, depth)?,
            Kind::Enum(_) | Kind::Struct(_) => {
                let path = if d == from { n.clone() } else { format!("super::{}::{n}", snake(d)) };
                format!("{path}::from_value({v})?")
            }
        },
    })
}

fn doc_enum(out: &mut String, indent: &str, prop: &Prop) {
    if !prop.inline_enum.is_empty() {
        let _ = writeln!(out, "{indent}/// One of: {}.", prop.inline_enum.join(", "));
    }
}

/// A struct (`to_value`, `from_value`) over `fields`, named `name`, in the module of `domain`.
/// Does a struct field of type `ty` need a `Box`: it names a struct that can reach `owner` again (a node with a child node), which
/// would make the owner infinitely large. A `Vec` is already indirection, so only a direct reference counts.
fn needs_box(p: &Protocol, ty: &Ty, owner: Option<(&str, &str)>) -> bool {
    let (Ty::Ref(d, n), Some((od, on))) = (ty, owner) else { return false };
    let mut seen = BTreeSet::new();
    if reach(p, ty, &mut seen).is_err() {
        return false;
    }
    let _ = (d, n);
    seen.contains(&(od.to_string(), on.to_string()))
}

fn emit_struct(out: &mut String, p: &Protocol, domain: &str, name: &str, fields: &[Prop], owner: Option<(&str, &str)>) -> Result<(), String> {
    let mut idents: Vec<String> = Vec::new();
    for f in fields {
        let mut id = ident(&f.name);
        while idents.contains(&id) {
            id.push('_');
        }
        idents.push(id);
    }
    let _ = writeln!(out, "    #[derive(Clone, Debug, PartialEq)]");
    let _ = writeln!(out, "    pub struct {name} {{");
    for (f, id) in fields.iter().zip(&idents) {
        doc_enum(out, "        ", f);
        let mut t = rust_ty(p, domain, &f.ty)?;
        if needs_box(p, &f.ty, owner) {
            t = format!("Box<{t}>");
        }
        let _ = writeln!(out, "        pub {id}: {},", if f.optional { format!("Option<{t}>") } else { t });
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    impl {name} {{");
    let _ = writeln!(out, "        pub fn to_value(&self) -> Value {{");
    if fields.is_empty() {
        let _ = writeln!(out, "            Value::Dict(Vec::new())");
    } else {
        let _ = writeln!(out, "            let mut d: Vec<(String, Value)> = Vec::new();");
        for (f, id) in fields.iter().zip(&idents) {
            if f.optional {
                let _ = writeln!(out, "            if let Some(x) = &self.{id} {{ d.push((\"{}\".to_string(), {})); }}", f.name, enc(p, &f.ty, "x", 0)?);
            } else {
                let _ = writeln!(out, "            d.push((\"{}\".to_string(), {}));", f.name, enc(p, &f.ty, &format!("(&self.{id})"), 0)?);
            }
        }
        let _ = writeln!(out, "            Value::Dict(d)");
    }
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        pub fn from_value(v: &Value) -> Result<{name}, DecodeError> {{");
    let _ = writeln!(out, "            let _ = codec::object(v, \"{domain}.{name}\")?;");
    let _ = writeln!(out, "            Ok({name} {{");
    for (f, id) in fields.iter().zip(&idents) {
        let ctx = format!("{domain}.{name}.{}", f.name);
        let mut d = dec(p, domain, &f.ty, "x", &ctx, 0)?;
        if needs_box(p, &f.ty, owner) {
            d = format!("Box::new({d})");
        }
        if f.optional {
            let _ = writeln!(out, "                {id}: match codec::opt(v, \"{}\") {{ Some(x) => Some({d}), None => None }},", f.name);
        } else {
            let _ = writeln!(out, "                {id}: {{ let x = codec::req(v, \"{}\", \"{domain}.{name}\")?; {d} }},", f.name);
        }
    }
    let _ = writeln!(out, "            }})");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    Ok(())
}

fn emit_enum(out: &mut String, name: &str, values: &[String]) {
    let mut variants: Vec<(String, &str)> = Vec::new();
    for v in values {
        let mut c = camel(v);
        while variants.iter().any(|(x, _)| *x == c) || c == "Other" {
            c.push('_');
        }
        variants.push((c, v));
    }
    let _ = writeln!(out, "    #[derive(Clone, Debug, PartialEq, Eq)]");
    let _ = writeln!(out, "    pub enum {name} {{");
    for (c, _) in &variants {
        let _ = writeln!(out, "        {c},");
    }
    let _ = writeln!(out, "        /// A value this build's protocol does not list: kept as sent, never read as a known one.");
    let _ = writeln!(out, "        Other(String),");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    impl {name} {{");
    let _ = writeln!(out, "        pub fn as_str(&self) -> &str {{");
    let _ = writeln!(out, "            match self {{");
    for (c, v) in &variants {
        let _ = writeln!(out, "                {name}::{c} => \"{v}\",");
    }
    let _ = writeln!(out, "                {name}::Other(s) => s,");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        pub fn to_value(&self) -> Value {{ Value::Str(self.as_str().to_string()) }}");
    let _ = writeln!(out, "        pub fn from_value(v: &Value) -> Result<{name}, DecodeError> {{");
    let _ = writeln!(out, "            let s = codec::string(v, \"{name}\")?;");
    let _ = writeln!(out, "            Ok(match s.as_str() {{");
    for (c, v) in &variants {
        let _ = writeln!(out, "                \"{v}\" => {name}::{c},");
    }
    let _ = writeln!(out, "                _ => {name}::Other(s),");
    let _ = writeln!(out, "            }})");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
}

/// Every type reachable from `ty`.
fn reach(p: &Protocol, ty: &Ty, seen: &mut BTreeSet<(String, String)>) -> Result<(), String> {
    match ty {
        Ty::List(inner) => reach(p, inner, seen),
        Ty::Ref(d, n) => {
            if !seen.insert((d.clone(), n.clone())) {
                return Ok(());
            }
            match resolve(p, d, n)? {
                Kind::Alias(t) => reach(p, &t.clone(), seen),
                Kind::Enum(_) => Ok(()),
                Kind::Struct(fields) => {
                    for f in fields.clone() {
                        reach(p, &f.ty, seen)?;
                    }
                    Ok(())
                }
            }
        }
        _ => Ok(()),
    }
}

/// The checked inputs of one generation.
pub struct Inputs<'a> {
    /// The text of `browser_protocol.json` and `js_protocol.json`.
    pub protocol: [&'a str; 2],
    /// `used.txt`.
    pub used: &'a str,
    /// What the header says the types were generated from (the pin's commit, the files' SHA-256).
    pub provenance: &'a str,
}

/// The names of `used.txt`: blank lines and `#` comments skipped, each `Domain.name`.
pub fn used_names(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (d, n) = line.split_once('.').ok_or_else(|| format!("used.txt: `{line}` is not Domain.name"))?;
        out.push((d.to_string(), n.to_string()));
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The generated source. Deterministic: the same inputs give the same bytes.
pub fn generate(inputs: &Inputs<'_>) -> Result<String, String> {
    let p = parse(&inputs.protocol)?;
    let used = used_names(inputs.used)?;
    let mut types: BTreeSet<(String, String)> = BTreeSet::new();
    let mut cmds: BTreeSet<(String, String)> = BTreeSet::new();
    let mut evs: BTreeSet<(String, String)> = BTreeSet::new();
    for key in &used {
        let (is_cmd, is_ev) = (p.commands.contains_key(key), p.events.contains_key(key));
        if !is_cmd && !is_ev {
            return Err(format!("{}.{} is neither a command nor an event of the pinned protocol", key.0, key.1));
        }
        if is_cmd {
            cmds.insert(key.clone());
            let m = &p.commands[key];
            for f in m.params.iter().chain(&m.returns) {
                reach(&p, &f.ty, &mut types)?;
            }
        }
        if is_ev {
            evs.insert(key.clone());
            for f in &p.events[key] {
                reach(&p, &f.ty, &mut types)?;
            }
        }
    }
    let mut domains: BTreeSet<&str> = BTreeSet::new();
    for (d, _) in types.iter().chain(&cmds).chain(&evs) {
        domains.insert(d);
    }
    let mut out = String::new();
    out.push_str("// @generated by iris-cdp-gen. DO NOT EDIT: `cargo run -p iris-cdp-gen -- write` rewrites this file, and\n");
    out.push_str("// tests/protocol_pin.rs regenerates it and fails on any difference.\n");
    for line in inputs.provenance.lines() {
        let _ = writeln!(out, "// {line}");
    }
    out.push_str("//\n// Only the commands and events iris speaks (protocol/used.txt) and the types they reach.\n\n");
    out.push_str("#![allow(clippy::all)]\n#![allow(non_camel_case_types)]\n\nuse crate::codec::{self, DecodeError};\nuse crate::{Command, EventType, Value};\n\n");
    let mut event_variants: Vec<(String, String, String)> = Vec::new();
    for dom in &domains {
        let _ = writeln!(out, "pub mod {} {{", snake(dom));
        out.push_str("    #![allow(unused_imports)]\n    use super::*;\n\n");
        let mut taken: BTreeSet<String> = BTreeSet::new();
        for (d, n) in types.iter().filter(|(d, _)| d == dom) {
            if !taken.insert(n.clone()) {
                return Err(format!("{d}.{n} is emitted twice"));
            }
            match resolve(&p, d, n)? {
                Kind::Alias(t) => {
                    let _ = writeln!(out, "    pub type {n} = {};", rust_ty(&p, dom, t)?);
                }
                Kind::Enum(values) => emit_enum(&mut out, n, values),
                Kind::Struct(fields) => emit_struct(&mut out, &p, dom, n, fields, Some((dom, n)))?,
            }
            out.push('\n');
        }
        for (d, n) in cmds.iter().filter(|(d, _)| d == dom) {
            let m = &p.commands[&(d.clone(), n.clone())];
            let (pname, rname) = (upper_first(n), format!("{}Returns", upper_first(n)));
            for nm in [&pname, &rname] {
                if !taken.insert(nm.clone()) {
                    return Err(format!("{d}.{n}: the name {nm} collides with another item of module {d}"));
                }
            }
            let _ = writeln!(out, "    /// `{d}.{n}`");
            emit_struct(&mut out, &p, dom, &pname, &m.params, None)?;
            emit_struct(&mut out, &p, dom, &rname, &m.returns, None)?;
            let _ = writeln!(out, "    impl Command for {pname} {{");
            let _ = writeln!(out, "        const METHOD: &'static str = \"{d}.{n}\";");
            let _ = writeln!(out, "        type Returns = {rname};");
            let _ = writeln!(out, "        fn params(&self) -> Value {{ self.to_value() }}");
            let _ = writeln!(out, "        fn decode(v: &Value) -> Result<{rname}, DecodeError> {{ {rname}::from_value(v) }}");
            let _ = writeln!(out, "    }}\n");
        }
        for (d, n) in evs.iter().filter(|(d, _)| d == dom) {
            let fields = &p.events[&(d.clone(), n.clone())];
            let ename = format!("{}Event", upper_first(n));
            if !taken.insert(ename.clone()) {
                return Err(format!("{d}.{n}: the name {ename} collides with another item of module {d}"));
            }
            let _ = writeln!(out, "    /// `{d}.{n}`");
            emit_struct(&mut out, &p, dom, &ename, fields, None)?;
            let _ = writeln!(out, "    impl EventType for {ename} {{ const METHOD: &'static str = \"{d}.{n}\"; }}\n");
            event_variants.push((format!("{d}.{n}"), format!("{d}{}", upper_first(n)), format!("{}::{ename}", snake(d))));
        }
        out.push_str("}\n\n");
    }
    out.push_str("/// Every event `decode_event` knows.\n#[derive(Clone, Debug, PartialEq)]\npub enum Event {\n");
    for (_, variant, path) in &event_variants {
        let _ = writeln!(out, "    {variant}({path}),");
    }
    out.push_str("}\n\n");
    out.push_str("/// `None` for an event this build has no type for; `Some(Err)` for one it has and the params do not fit.\n");
    out.push_str("pub fn decode_event(method: &str, params: &Value) -> Option<Result<Event, DecodeError>> {\n    Some(match method {\n");
    for (name, variant, path) in &event_variants {
        let _ = writeln!(out, "        \"{name}\" => {path}::from_value(params).map(Event::{variant}),");
    }
    out.push_str("        _ => return None,\n    })\n}\n\n");
    out.push_str("/// Every command and event name this file has types for (`protocol/used.txt`).\npub const USED: &[&str] = &[\n");
    for (d, n) in &used {
        let _ = writeln!(out, "    \"{d}.{n}\",");
    }
    out.push_str("];\n");
    Ok(out)
}

/// The pin's text, read for the one thing the generator and its test both check: each file's SHA-256 and size.
pub fn check_pin(pin_text: &str, files: &[(&str, &[u8])]) -> Result<String, String> {
    let pin = json::loads(pin_text.as_bytes()).map_err(|e| format!("PIN.json does not parse: {e:?}"))?;
    let mut provenance = String::new();
    let _ = writeln!(provenance, "Protocol: {} commit {} ({}), for Chrome {}", s(&pin, "source").unwrap_or("?"), s(&pin, "commit").unwrap_or("?"), s(&pin, "roll").unwrap_or("?"), s(&pin, "chrome").unwrap_or("?"));
    for entry in list(&pin, "files") {
        let path = s(entry, "path").ok_or("a pinned file with no path")?;
        let want = s(entry, "sha256").ok_or("a pinned file with no sha256")?;
        let (_, bytes) = files.iter().find(|(p, _)| *p == path).ok_or_else(|| format!("{path} is pinned and was not given"))?;
        let got = sha256::hex(bytes);
        if got != want {
            return Err(format!("{path}: SHA-256 is {got}, the pin says {want}"));
        }
        if let Some(Value::Int(n)) = entry.get("bytes") {
            if *n != bytes.len() as i64 {
                return Err(format!("{path}: {} bytes, the pin says {n}", bytes.len()));
            }
        }
        let _ = writeln!(provenance, "  {path} sha256 {want}");
    }
    Ok(provenance)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_protocol_spelling_rules() {
        assert_eq!(snake("frameId"), "frame_id");
        assert_eq!(snake("DOMSnapshot"), "dom_snapshot");
        assert_eq!(snake("isURLBlocked"), "is_url_blocked");
        assert_eq!(snake("IO"), "io");
        assert_eq!(ident("type"), "type_");
        assert_eq!(camel("script-src"), "ScriptSrc");
        assert_eq!(camel("2d"), "V2d");
        assert_eq!(upper_first("navigate"), "Navigate");
    }

    #[test]
    fn a_tiny_protocol_generates_and_a_second_run_is_the_same_bytes() {
        let browser = r#"{"version":{"major":"1","minor":"3"},"domains":[{"domain":"Demo","types":[
            {"id":"Id","type":"string"},
            {"id":"Kind","type":"string","enum":["a-b","c"]},
            {"id":"Box","type":"object","properties":[{"name":"id","$ref":"Id"},{"name":"kind","$ref":"Kind","optional":true},{"name":"n","type":"array","items":{"type":"integer"}}]}],
            "commands":[{"name":"go","parameters":[{"name":"box","$ref":"Box"},{"name":"mode","type":"string","enum":["x","y"],"optional":true}],"returns":[{"name":"ok","type":"boolean"}]}],
            "events":[{"name":"gone","parameters":[{"name":"box","$ref":"Box"}]}]}]}"#;
        let js = r#"{"version":{"major":"1","minor":"3"},"domains":[]}"#;
        let inputs = Inputs { protocol: [browser, js], used: "# c\nDemo.go\nDemo.gone\n", provenance: "test" };
        let a = generate(&inputs).unwrap();
        assert_eq!(a, generate(&inputs).unwrap());
        for want in ["pub struct Go {", "pub struct GoReturns {", "pub struct GoneEvent {", "pub enum Kind {", "DemoGone(demo::GoneEvent)"] {
            assert!(a.contains(want), "{want}");
        }
        assert!(a.contains("AB,") && a.contains("\"a-b\" => Kind::AB"), "{a}");
        assert!(generate(&Inputs { used: "Demo.missing\n", ..inputs }).is_err());
    }

    #[test]
    fn a_pin_with_a_wrong_hash_is_refused() {
        let pin = r#"{"source":"s","commit":"c","roll":"r","chrome":"1","files":[{"path":"f.json","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}]}"#;
        assert!(check_pin(pin, &[("f.json", b"abc")]).is_ok());
        assert!(check_pin(pin, &[("f.json", b"abd")]).is_err());
        assert!(check_pin(pin, &[]).is_err());
    }
}
