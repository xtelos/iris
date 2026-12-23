//! The frozen CLI's parser, in Rust: a port of Python 3.10's `argparse` for exactly the shapes `grammar.rs` uses.
//!
//! It decides, from argv alone and before anything runs, three things the routing table needs: the deepest parser the
//! argv reached (`path`), the flags it used, and what the parse ended in (a clean parse, `-h`, a usage error with the
//! exact message argparse prints, or a group verb asked for nothing). The frozen `bin/iris` is the oracle, and it is
//! frozen on Python 3.10: `tests/front_grammar.py` records what the real parser does with 25,000 argv lists and
//! `tests/differential.rs` replays them here. Where this port is not the real argparse, the corpus is where it shows.
//!
//! The port keeps argparse's own structure on purpose (`_parse_known_args`, `consume_optional`, `consume_positionals`,
//! the `O`/`A`/`-` pattern string and the nargs patterns as small backtracking matchers), so a difference is a bug
//! in a named function and not a re-derivation that agrees on the cases somebody thought of.

use std::collections::BTreeMap;

use iris_verdict::pystr;

use crate::grammar::PARSERS;
use crate::model::{Action, Arg, Nargs, ParserDef};
use crate::types;

/// Why a parse stopped before the end: `-h` (argparse prints help and exits 0, which is the Python's to print), or a
/// usage error raised by the parser whose `prog` is named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    Help,
    Version,
    Error { prog: &'static str, message: String },
}

/// What a parse ended in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Parsed cleanly and the deepest parser names a verb that runs.
    Ok,
    /// `-h` or `--help` (or an abbreviation) was taken.
    Help,
    /// `--version` (or an abbreviation) was taken at the root: the front prints the version and exits 0.
    Version,
    /// A usage error: stderr is the `prog`'s usage block then `prog: error: message`, exit 2.
    Error { prog: &'static str, message: String },
    /// Parsed cleanly but the deepest parser is a group (or the root) and no verb under it was named: its usage
    /// goes to stdout and the exit is 2 (`cli.main` and the three `_*_usage` handlers).
    GroupUsage { prog: &'static str },
}

/// The result of reading one argv.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub kind: Kind,
    /// The path of the deepest parser entered, the verb words joined by a space (empty for the root).
    pub path: &'static str,
    /// The first option string of every option action taken (`-h` excluded), sorted, once each. An action counts when
    /// argparse converts its value, before the conversion can fail.
    pub flags: Vec<&'static str>,
    /// The one value of every store (and `append`) action taken, in the order argparse took them, keyed by the option string (`--repo`) or
    /// by the positional's `dest` (`port`, `action`, `path`). The last of a repeated store option is the one the Python keeps; an
    /// `append` option (`--allow-host`, `--allow-scheme`) keeps every one, which [`Parsed::all`] lists.
    pub values: Vec<(&'static str, String)>,
}

impl Parsed {
    /// The value the Python's namespace holds for `key` (an option string or a positional's `dest`), when one was given.
    #[must_use]
    pub fn value(&self, key: &str) -> Option<&str> {
        self.values.iter().rev().find(|(k, _)| *k == key).map(|(_, v)| v.as_str())
    }

    /// [`Parsed::value`] as the frozen CLI READS a caller's target: by truthiness (`if args.session:`, `if args.url:`, `if args.repo:`), so an empty text is "not given" (P8-48c stage 4).
    #[must_use]
    pub fn truthy(&self, key: &str) -> Option<&str> {
        self.value(key).filter(|v| !v.is_empty())
    }

    /// Every value given for `key`, in order (the list an `append` option builds).
    #[must_use]
    pub fn all(&self, key: &str) -> Vec<String> {
        self.values.iter().filter(|(k, _)| *k == key).map(|(_, v)| v.clone()).collect()
    }
}

#[derive(Default)]
struct Trace {
    parsers: Vec<&'static ParserDef>,
    flags: Vec<&'static str>,
    values: Vec<(&'static str, String)>,
}

/// The parser definition for a path (`""`, `shoot`, `session open`).
#[must_use]
pub fn parser_at(path: &str) -> Option<&'static ParserDef> {
    PARSERS.iter().find(|p| p.path == path)
}

/// Read an argv (without the program name) the way `iris.cli.main` does before it runs a verb.
#[must_use]
pub fn parse(args: &[String]) -> Parsed {
    parse_in(args, false)
}

/// [`parse`] for an argv that went through `os.fsdecode` ([`iris_session::pyprint::fsdecode`], P8-48c): a byte that is not UTF-8 is the stand-in of a lone surrogate
/// ([`iris_verdict::standin`]) and a real U+10FFFF is doubled, so the messages spell the stand-in as the Python's `repr` does (`'\udcff'`). The parse itself is the same
/// one; only the printing of the text it was given differs, which is why a caller with an argv that holds no stand-in calls [`parse`] (a real U+10FFFF there is a character).
#[must_use]
pub fn parse_decoded(args: &[String]) -> Parsed {
    parse_in(args, true)
}

fn parse_in(args: &[String], standin: bool) -> Parsed {
    let root = parser_at("").expect("the grammar has a root parser");
    let mut tr = Trace::default();
    let result = parse_known(root, args, &mut tr, standin).and_then(|extras| {
        if extras.is_empty() {
            Ok(())
        } else {
            Err(Stop::Error { prog: root.prog, message: format!("unrecognized arguments: {}", extras.join(" ")) })
        }
    });
    let deepest = *tr.parsers.last().expect("the root parser was entered");
    let mut flags = tr.flags;
    let values = tr.values;
    flags.sort_unstable();
    flags.dedup();
    let kind = match result {
        Err(Stop::Help) => Kind::Help,
        Err(Stop::Version) => Kind::Version,
        Err(Stop::Error { prog, message }) => Kind::Error { prog, message },
        Ok(()) if deepest.args.iter().any(|a| a.action == Action::Parser) => Kind::GroupUsage { prog: deepest.prog },
        Ok(()) => Kind::Ok,
    };
    Parsed { kind, path: deepest.path, flags, values }
}

// ------------------------------------------------------------------------------------------------ the pattern matcher

/// One element of an nargs pattern: `-*` and `[-AO]*` (`Star`), `A` (`One`), `A?` (`Opt`).
#[derive(Clone, Copy)]
enum Item {
    Star(&'static [u8]),
    One,
    Opt,
}

const DASH: &[u8] = b"-";
const ANY: &[u8] = b"-AO";

/// `_get_nargs_pattern`, with the `-*` removed for an option (as argparse does: `--` only precedes positionals).
fn items(arg: &Arg) -> Vec<Item> {
    let option = !arg.strings.is_empty();
    let core = match arg.nargs {
        Nargs::One => vec![Item::One],
        Nargs::Optional => vec![Item::Opt],
        Nargs::Zero => vec![],
        Nargs::Parser => return vec![Item::Star(DASH), Item::One, Item::Star(ANY)],
    };
    if option {
        core
    } else {
        let mut v = vec![Item::Star(DASH)];
        v.extend(core);
        v.push(Item::Star(DASH));
        v
    }
}

/// `re.match` of the concatenated groups against the start of `s` (the end is not anchored), greedy with backtracking.
/// The length each group captured, or `None` when no way of matching exists.
fn match_groups(groups: &[Vec<Item>], s: &[u8]) -> Option<Vec<usize>> {
    let flat: Vec<(usize, Item)> = groups.iter().enumerate().flat_map(|(g, v)| v.iter().map(move |it| (g, *it))).collect();
    let mut lens = vec![0usize; groups.len()];
    fn go(flat: &[(usize, Item)], i: usize, pos: usize, s: &[u8], lens: &mut Vec<usize>) -> bool {
        let Some(&(g, item)) = flat.get(i) else { return true };
        match item {
            Item::Star(set) => {
                let mut max = 0;
                while pos + max < s.len() && set.contains(&s[pos + max]) {
                    max += 1;
                }
                for take in (0..=max).rev() {
                    lens[g] += take;
                    if go(flat, i + 1, pos + take, s, lens) {
                        return true;
                    }
                    lens[g] -= take;
                }
                false
            }
            Item::One => {
                if pos < s.len() && s[pos] == b'A' {
                    lens[g] += 1;
                    if go(flat, i + 1, pos + 1, s, lens) {
                        return true;
                    }
                    lens[g] -= 1;
                }
                false
            }
            Item::Opt => {
                if pos < s.len() && s[pos] == b'A' {
                    lens[g] += 1;
                    if go(flat, i + 1, pos + 1, s, lens) {
                        return true;
                    }
                    lens[g] -= 1;
                }
                go(flat, i + 1, pos, s, lens)
            }
        }
    }
    go(&flat, 0, 0, s, &mut lens).then_some(lens)
}

// ------------------------------------------------------------------------------------------------ small readers

/// `_negative_number_matcher.match(s)`: `^-\d+$|^-\d*\.\d+$` (`\d` is any Unicode decimal digit, and `$` also
/// matches before one trailing newline).
fn looks_like_negative_number(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('-') else { return false };
    let rest = rest.strip_suffix('\n').unwrap_or(rest);
    let decimal = |t: &str| t.chars().all(pystr::is_decimal);
    if !rest.is_empty() && decimal(rest) {
        return true;
    }
    match rest.split_once('.') {
        Some((before, after)) => decimal(before) && !after.is_empty() && decimal(after),
        None => false,
    }
}

/// `repr(s)`, reading a stand-in as the lone surrogate it is when the argv was decoded ([`parse_decoded`]).
fn repr(s: &str, standin: bool) -> String {
    if standin { pystr::str_repr_standin(s) } else { pystr::str_repr(s) }
}

/// `_get_action_name`.
fn action_name(arg: &Arg) -> Option<String> {
    if !arg.strings.is_empty() {
        Some(arg.strings.join("/"))
    } else if let Some(m) = arg.metavar {
        Some(m.to_string())
    } else if !arg.dest.is_empty() {
        Some(arg.dest.to_string())
    } else {
        arg.choices.map(|c| format!("{{{}}}", c.join(",")))
    }
}

struct OptTuple {
    action: Option<usize>,
    option_string: String,
    explicit: Option<String>,
}

struct Run<'a> {
    p: &'static ParserDef,
    argv: &'a [String],
    /// The argv went through `os.fsdecode` ([`parse_decoded`]): the messages spell a stand-in as the Python spells the surrogate.
    standin: bool,
    /// `_option_string_actions` in insertion order: `(option string, index into p.args)`.
    option_strings: Vec<(&'static str, usize)>,
    pattern: Vec<u8>,
    optidx: BTreeMap<usize, OptTuple>,
    seen: Vec<bool>,
    seen_non_default: Vec<bool>,
    extras: Vec<String>,
    sub_extras: Vec<String>,
    positionals: Vec<usize>,
    conflicts: Vec<Vec<usize>>,
}

/// What `_get_values` produced that matters here: whether the value is the action's default object (so the action does
/// not count as present for a mutually exclusive group).
struct Values {
    non_default: bool,
}

impl Run<'_> {
    fn error(&self, message: String) -> Stop {
        Stop::Error { prog: self.p.prog, message }
    }

    /// `ArgumentError(action, message)` as `parse_known_args` turns it into `parser.error(str(err))`.
    fn arg_error(&self, a: usize, message: &str) -> Stop {
        match action_name(&self.p.args[a]) {
            Some(name) => self.error(format!("argument {name}: {message}")),
            None => self.error(message.to_string()),
        }
    }

    fn lookup(&self, option_string: &str) -> Option<usize> {
        self.option_strings.iter().find(|(s, _)| *s == option_string).map(|&(_, i)| i)
    }

    fn has_negative_number_optionals(&self) -> bool {
        self.option_strings.iter().any(|(s, _)| looks_like_negative_number(s))
    }

    /// `_get_option_tuples`: every way `option_string` could be read as a (possibly abbreviated) option.
    fn option_tuples(&self, option_string: &str) -> Vec<OptTuple> {
        let chars: Vec<char> = option_string.chars().collect();
        let mut result = Vec::new();
        if chars[0] == '-' && chars[1] == '-' {
            let (prefix, explicit) = match option_string.split_once('=') {
                Some((p, e)) => (p, Some(e.to_string())),
                None => (option_string, None),
            };
            for &(s, idx) in &self.option_strings {
                if s.starts_with(prefix) {
                    result.push(OptTuple { action: Some(idx), option_string: s.to_string(), explicit: explicit.clone() });
                }
            }
        } else if chars[0] == '-' {
            let short_prefix: String = chars[..2].iter().collect();
            let short_explicit: String = chars[2..].iter().collect();
            for &(s, idx) in &self.option_strings {
                if s == short_prefix {
                    result.push(OptTuple { action: Some(idx), option_string: s.to_string(), explicit: Some(short_explicit.clone()) });
                } else if s.starts_with(option_string) {
                    result.push(OptTuple { action: Some(idx), option_string: s.to_string(), explicit: None });
                }
            }
        }
        result
    }

    /// `_parse_optional`.
    fn parse_optional(&self, arg: &str) -> Result<Option<OptTuple>, Stop> {
        let Some(first) = arg.chars().next() else { return Ok(None) };
        if first != '-' {
            return Ok(None);
        }
        if let Some(idx) = self.lookup(arg) {
            return Ok(Some(OptTuple { action: Some(idx), option_string: arg.to_string(), explicit: None }));
        }
        if arg.chars().count() == 1 {
            return Ok(None);
        }
        if let Some((option_string, explicit)) = arg.split_once('=') {
            if let Some(idx) = self.lookup(option_string) {
                return Ok(Some(OptTuple { action: Some(idx), option_string: option_string.to_string(), explicit: Some(explicit.to_string()) }));
            }
        }
        let mut tuples = self.option_tuples(arg);
        if tuples.len() > 1 {
            let options: Vec<&str> = tuples.iter().map(|t| t.option_string.as_str()).collect();
            return Err(self.error(format!("ambiguous option: {arg} could match {}", options.join(", "))));
        }
        if let Some(t) = tuples.pop() {
            return Ok(Some(t));
        }
        if looks_like_negative_number(arg) && !self.has_negative_number_optionals() {
            return Ok(None);
        }
        if arg.contains(' ') {
            return Ok(None);
        }
        Ok(Some(OptTuple { action: None, option_string: arg.to_string(), explicit: None }))
    }

    /// `_match_argument`: how many of the strings after an option it takes, or the error argparse raises.
    fn match_argument(&self, a: usize, pattern: &[u8]) -> Result<usize, Stop> {
        let arg = &self.p.args[a];
        match match_groups(&[items(arg)], pattern) {
            Some(lens) => Ok(lens[0]),
            None => {
                let msg = match arg.nargs {
                    Nargs::One => "expected one argument",
                    Nargs::Optional => "expected at most one argument",
                    // nargs=0 and PARSER always match what is offered
                    Nargs::Zero | Nargs::Parser => "expected one argument",
                };
                Err(self.arg_error(a, msg))
            }
        }
    }

    /// `_match_arguments_partial`: the lengths the first positionals take, as many of them as match together.
    fn match_partial(&self, pattern: &[u8]) -> Vec<usize> {
        for i in (1..=self.positionals.len()).rev() {
            let groups: Vec<Vec<Item>> = self.positionals[..i].iter().map(|&a| items(&self.p.args[a])).collect();
            if let Some(lens) = match_groups(&groups, pattern) {
                return lens;
            }
        }
        Vec::new()
    }

    fn check_choices(&self, a: usize, value: &str) -> Result<(), Stop> {
        if let Some(choices) = self.p.args[a].choices {
            if !choices.contains(&value) {
                let shown: Vec<String> = choices.iter().map(|c| repr(c, false)).collect();
                return Err(self.arg_error(a, &format!("invalid choice: {} (choose from {})", repr(value, self.standin), shown.join(", "))));
            }
        }
        Ok(())
    }

    fn convert(&self, a: usize, value: &str) -> Result<(), Stop> {
        match types::problem(self.p.args[a].ty, value, self.standin) {
            Some(message) => Err(self.arg_error(a, &message)),
            None => Ok(()),
        }
    }

    /// `_get_values`: convert and check what an action was handed.
    fn get_values(&self, a: usize, mut strings: Vec<String>) -> Result<Values, Stop> {
        let arg = &self.p.args[a];
        if arg.nargs != Nargs::Parser {
            if let Some(pos) = strings.iter().position(|s| s == "--") {
                strings.remove(pos);
            }
        }
        if strings.is_empty() && arg.nargs == Nargs::Optional {
            // the default (None): nothing to convert, and it is the default object itself
            return Ok(Values { non_default: false });
        }
        if strings.len() == 1 && matches!(arg.nargs, Nargs::One | Nargs::Optional) {
            self.convert(a, &strings[0])?;
            self.check_choices(a, &strings[0])?;
        } else if arg.nargs == Nargs::Parser {
            for s in &strings {
                self.convert(a, s)?;
            }
            self.check_choices(a, &strings[0])?;
        } else {
            for s in &strings {
                self.convert(a, s)?;
                self.check_choices(a, s)?;
            }
        }
        Ok(Values { non_default: true })
    }

    /// `take_action`.
    fn take_action(&mut self, a: usize, strings: Vec<String>, tr: &mut Trace) -> Result<(), Stop> {
        self.seen[a] = true;
        let arg = &self.p.args[a];
        if !arg.strings.is_empty() && arg.action != Action::Help && arg.action != Action::Version {
            tr.flags.push(arg.strings[0]);
        }
        let values = self.get_values(a, strings.clone())?;
        if arg.action == Action::Store || arg.action == Action::Append {
            // the value argparse keeps (an `append` option keeps each one: [`Parsed::all`]): the first string left once a `--` is dropped
            let mut given: Vec<&String> = strings.iter().collect();
            if let Some(pos) = given.iter().position(|s| s.as_str() == "--") {
                given.remove(pos);
            }
            if let Some(first) = given.first() {
                tr.values.push((arg.strings.first().copied().unwrap_or(arg.dest), (*first).clone()));
            }
        }
        if values.non_default {
            self.seen_non_default[a] = true;
            for &c in &self.conflicts[a] {
                if self.seen_non_default[c] {
                    let other = action_name(&self.p.args[c]).unwrap_or_default();
                    return Err(self.arg_error(a, &format!("not allowed with argument {other}")));
                }
            }
        }
        match arg.action {
            Action::Help => Err(Stop::Help),
            Action::Version => Err(Stop::Version),
            Action::Parser => {
                let name = &strings[0];
                let path = if self.p.path.is_empty() { name.clone() } else { format!("{} {name}", self.p.path) };
                let child = parser_at(&path).expect("the choices of a subcommand chooser are its parsers");
                let extras = parse_known(child, &strings[1..], tr, self.standin)?;
                self.sub_extras.extend(extras);
                Ok(())
            }
            Action::Store | Action::StoreTrue | Action::Append => Ok(()),
        }
    }

    /// `consume_optional`.
    fn consume_optional(&mut self, start: usize, tr: &mut Trace) -> Result<usize, Stop> {
        let t = &self.optidx[&start];
        let mut action = t.action;
        let mut option_string = t.option_string.clone();
        let mut explicit = t.explicit.clone();
        let mut tuples: Vec<(usize, Vec<String>)> = Vec::new();
        let stop;
        loop {
            let Some(a) = action else {
                self.extras.push(self.argv[start].clone());
                return Ok(start + 1);
            };
            if let Some(exp) = explicit.clone() {
                let arg_count = self.match_argument(a, b"A")?;
                let oc: Vec<char> = option_string.chars().collect();
                if arg_count == 0 && oc[1] != '-' && !exp.is_empty() {
                    tuples.push((a, Vec::new()));
                    let mut rest = exp.chars();
                    let first = rest.next().expect("a non-empty explicit argument");
                    option_string = format!("{}{first}", oc[0]);
                    let tail: String = rest.collect();
                    match self.lookup(&option_string) {
                        Some(idx) => {
                            action = Some(idx);
                            explicit = if tail.is_empty() { None } else { Some(tail) };
                        }
                        None => return Err(self.arg_error(a, &format!("ignored explicit argument {}", repr(&exp, self.standin)))),
                    }
                } else if arg_count == 1 {
                    stop = start + 1;
                    tuples.push((a, vec![exp]));
                    break;
                } else {
                    return Err(self.arg_error(a, &format!("ignored explicit argument {}", repr(&exp, self.standin))));
                }
            } else {
                let from = start + 1;
                let n = self.match_argument(a, &self.pattern[from..])?;
                stop = from + n;
                tuples.push((a, self.argv[from..stop].to_vec()));
                break;
            }
        }
        for (a, args) in tuples {
            self.take_action(a, args, tr)?;
        }
        Ok(stop)
    }

    /// `consume_positionals`.
    fn consume_positionals(&mut self, start: usize, tr: &mut Trace) -> Result<usize, Stop> {
        let counts = self.match_partial(&self.pattern[start..]);
        let mut at = start;
        let todo: Vec<usize> = self.positionals[..counts.len()].to_vec();
        for (a, count) in todo.into_iter().zip(counts.iter().copied()) {
            let args = self.argv[at..at + count].to_vec();
            at += count;
            self.take_action(a, args, tr)?;
        }
        self.positionals.drain(..counts.len());
        Ok(at)
    }
}

/// `parse_known_args` of one parser: its unrecognized arguments, or the stop.
fn parse_known(p: &'static ParserDef, argv: &[String], tr: &mut Trace, standin: bool) -> Result<Vec<String>, Stop> {
    tr.parsers.push(p);
    let mut option_strings = Vec::new();
    for (i, arg) in p.args.iter().enumerate() {
        for s in arg.strings {
            option_strings.push((*s, i));
        }
    }
    let mut conflicts: Vec<Vec<usize>> = vec![Vec::new(); p.args.len()];
    for g in p.groups {
        for (i, &m) in g.members.iter().enumerate() {
            conflicts[m].extend_from_slice(&g.members[..i]);
            conflicts[m].extend_from_slice(&g.members[i + 1..]);
        }
    }
    let positionals: Vec<usize> = p.args.iter().enumerate().filter(|(_, a)| a.strings.is_empty()).map(|(i, _)| i).collect();
    let mut run = Run {
        p,
        argv,
        standin,
        option_strings,
        pattern: Vec::new(),
        optidx: BTreeMap::new(),
        seen: vec![false; p.args.len()],
        seen_non_default: vec![false; p.args.len()],
        extras: Vec::new(),
        sub_extras: Vec::new(),
        positionals,
        conflicts,
    };
    // the pattern string: an `O` where an option is, an `A` where an argument is, a `-` for `--` (and an `A` for everything after it)
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == "--" {
            run.pattern.push(b'-');
            run.pattern.extend(std::iter::repeat_n(b'A', argv.len() - i - 1));
            break;
        }
        match run.parse_optional(&argv[i])? {
            None => run.pattern.push(b'A'),
            Some(t) => {
                run.optidx.insert(i, t);
                run.pattern.push(b'O');
            }
        }
        i += 1;
    }

    let max_option = run.optidx.keys().next_back().copied();
    let mut start = 0usize;
    while max_option.is_some_and(|m| start <= m) {
        let next_option = *run.optidx.range(start..).next().expect("an option at or after start").0;
        if start != next_option {
            let end = run.consume_positionals(start, tr)?;
            if end > start {
                start = end;
                continue;
            }
            start = end;
        }
        if !run.optidx.contains_key(&start) {
            run.extras.extend_from_slice(&argv[start..next_option]);
            start = next_option;
        }
        start = run.consume_optional(start, tr)?;
    }
    let stop = run.consume_positionals(start, tr)?;
    run.extras.extend_from_slice(&argv[stop..]);

    let missing: Vec<String> = p
        .args
        .iter()
        .enumerate()
        .filter(|(i, a)| !run.seen[*i] && a.required)
        .map(|(_, a)| action_name(a).unwrap_or_default())
        .collect();
    if !missing.is_empty() {
        return Err(run.error(format!("the following arguments are required: {}", missing.join(", "))));
    }
    for g in p.groups {
        if g.required && !g.members.iter().any(|&m| run.seen_non_default[m]) {
            let names: Vec<String> = g.members.iter().map(|&m| action_name(&p.args[m]).unwrap_or_default()).collect();
            return Err(run.error(format!("one of the arguments {} is required", names.join(" "))));
        }
    }
    let mut extras = run.extras;
    extras.extend(run.sub_extras);
    Ok(extras)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn kind(v: &[&str]) -> Kind {
        parse(&args(v)).kind
    }

    #[test]
    fn a_clean_parse_names_the_verb_and_the_flags() {
        let p = parse(&args(&["shoot", "http://localhost:1/", "--json", "--dpr", "2"]));
        assert_eq!(p.kind, Kind::Ok);
        assert_eq!(p.path, "shoot");
        assert_eq!(p.flags, vec!["--dpr", "--json"]);
    }

    #[test]
    fn an_abbreviation_is_the_flag_it_abbreviates() {
        let p = parse(&args(&["shoot", "http://localhost:1/", "--js"]));
        assert_eq!(p.kind, Kind::Ok);
        assert_eq!(p.flags, vec!["--json"]);
    }

    #[test]
    fn no_verb_and_a_group_with_no_sub_verb_print_usage_and_exit_2() {
        assert_eq!(kind(&[]), Kind::GroupUsage { prog: "iris" });
        assert_eq!(kind(&["media"]), Kind::GroupUsage { prog: "iris media" });
        assert_eq!(kind(&["session"]), Kind::GroupUsage { prog: "iris session" });
        assert_eq!(kind(&["tab"]), Kind::GroupUsage { prog: "iris tab" });
        assert_eq!(parse(&args(&["tab"])).path, "tab");
    }

    #[test]
    fn help_is_taken_in_order_and_is_not_answered_here() {
        assert_eq!(kind(&["-h"]), Kind::Help);
        assert_eq!(kind(&["shoot", "--help"]), Kind::Help);
        assert_eq!(kind(&["shoot", "--he"]), Kind::Help);
        // an error before the -h wins, as in argparse
        assert!(matches!(kind(&["shoot", "x", "--dpr", "0", "-h"]), Kind::Error { .. }));
    }

    #[test]
    fn version_is_taken_where_it_stands_and_only_at_the_root() {
        assert_eq!(kind(&["--version"]), Kind::Version);
        assert_eq!(kind(&["--vers"]), Kind::Version);
        // the version action fires at its own position: before the verb it wins, after it the verb's parser does not know the flag
        assert_eq!(kind(&["--version", "bogus"]), Kind::Version);
        assert!(matches!(kind(&["shoot", "x", "--version"]), Kind::Error { .. }));
        // a verb's `-h` after it is never reached
        assert_eq!(kind(&["--version", "-h"]), Kind::Version);
        assert_eq!(kind(&["-h", "--version"]), Kind::Help);
        assert!(!parse(&args(&["--version"])).flags.contains(&"--version"), "like -h, it is no flag of a verb");
    }

    #[test]
    fn the_unknown_verb_error_is_argparses_words() {
        match kind(&["bogus"]) {
            Kind::Error { prog, message } => {
                assert_eq!(prog, "iris");
                assert!(message.starts_with("argument cmd: invalid choice: 'bogus' (choose from 'doctor', 'media',"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_unrecognized_argument_is_the_roots_error_and_the_verb_is_the_deepest_parser() {
        let p = parse(&args(&["shoot", "http://localhost:1/", "--json", "--after", "x.json"]));
        assert_eq!(p.path, "shoot");
        assert_eq!(p.kind, Kind::Error { prog: "iris", message: "unrecognized arguments: --after x.json".to_string() });
        assert_eq!(p.flags, vec!["--json"]);
    }

    #[test]
    fn a_bad_number_is_the_verbs_own_error_and_the_flag_counts_as_used() {
        let p = parse(&args(&["ports", "nan", "--json"]));
        assert_eq!(p.kind, Kind::Error { prog: "iris ports", message: "argument port: invalid int value: 'nan'".to_string() });
        let p = parse(&args(&["shoot", "http://localhost:1/", "--json", "--dpr", "0", "--out", "x"]));
        assert_eq!(
            p.kind,
            Kind::Error { prog: "iris shoot", message: "argument --dpr: --dpr must be a whole number from 1 to 4, got '0'".to_string() }
        );
        // argparse stops at the bad value: the flags after it were never read
        assert_eq!(p.flags, vec!["--dpr", "--json"]);
    }

    #[test]
    fn a_mutually_exclusive_group_and_a_required_option_are_checked() {
        match kind(&["observe", "--json"]) {
            Kind::Error { prog, message } => {
                assert_eq!(prog, "iris observe");
                assert_eq!(message, "one of the arguments --session --url --repo is required");
            }
            other => panic!("{other:?}"),
        }
        match kind(&["observe", "--session", "a", "--url", "u"]) {
            Kind::Error { prog, message } => {
                assert_eq!(prog, "iris observe");
                assert_eq!(message, "argument --url: not allowed with argument --session");
            }
            other => panic!("{other:?}"),
        }
        match kind(&["act", "--ref", "e1"]) {
            Kind::Error { message, .. } => assert!(message.starts_with("the following arguments are required: --session"), "{message}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_ambiguous_abbreviation_lists_what_it_could_be_in_definition_order() {
        match kind(&["shoot", "http://localhost:1/", "--a"]) {
            Kind::Error { prog, message } => {
                assert_eq!(prog, "iris shoot");
                assert!(message.starts_with("ambiguous option: --a could match --allow-scheme, "), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_missing_value_and_an_explicit_value_on_a_flag_are_argparses_errors() {
        match kind(&["shoot", "http://localhost:1/", "--out"]) {
            Kind::Error { message, .. } => assert_eq!(message, "argument --out: expected one argument"),
            other => panic!("{other:?}"),
        }
        match kind(&["shoot", "http://localhost:1/", "--json=x"]) {
            Kind::Error { message, .. } => assert_eq!(message, "argument --json: ignored explicit argument 'x'"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn negative_numbers_are_values_and_a_dash_alone_is_a_positional() {
        assert_eq!(kind(&["ports", "-5"]), Kind::Ok);
        assert_eq!(kind(&["shoot", "-"]), Kind::Ok);
        assert!(looks_like_negative_number("-5"));
        assert!(looks_like_negative_number("-.5"));
        assert!(looks_like_negative_number("-5\n"));
        assert!(looks_like_negative_number("-\u{663}"));
        assert!(!looks_like_negative_number("-"));
        assert!(!looks_like_negative_number("-5x"));
        assert!(!looks_like_negative_number("-5."));
        assert!(!looks_like_negative_number("5"));
    }

    #[test]
    fn the_matcher_is_greedy_and_backtracks() {
        let two = vec![vec![Item::Star(DASH), Item::One, Item::Star(DASH)], vec![Item::Star(DASH), Item::One, Item::Star(DASH)]];
        assert_eq!(match_groups(&two, b"A-A"), Some(vec![2, 1]));
        assert_eq!(match_groups(&two, b"A"), None);
        let parser = vec![Item::Star(DASH), Item::One, Item::Star(ANY)];
        assert_eq!(match_groups(&[parser], b"AAOA"), Some(vec![4]));
        let opt = vec![Item::Star(DASH), Item::Opt, Item::Star(DASH)];
        assert_eq!(match_groups(&[opt], b"O"), Some(vec![0]));
    }
}
