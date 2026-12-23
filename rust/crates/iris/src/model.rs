//! The shapes `grammar.rs` (generated from the frozen Python's `argparse` parsers) is written in.
//!
//! Only what the frozen CLI uses is modelled. `tests/front_grammar.py` refuses to generate a grammar that uses a
//! parser feature this file has no variant for, so a new shape of flag in `cli.py` stops the generator and never
//! becomes a silent gap in the front.

/// What argparse does with an argument once it is matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// `store`: keep the one value.
    Store,
    /// `store_true`: a flag with no value.
    StoreTrue,
    /// `append`: keep every value (a repeatable flag).
    Append,
    /// `help`: print help and exit 0. The front answers it (P8-48c) with the parser's own `help` text, the frozen CLI's `format_help()` at the pinned 80 columns.
    Help,
    /// `version`: print `<prog> <crate version>` and exit 0, at the position the flag stands (an ADDITION to the frozen CLI's parser, like `iris browser`: the root's only
    /// flag beside `-h`). The front answers it ([`crate::argparse::Kind::Version`]); no verb sees it.
    Version,
    /// The subcommand chooser (`add_subparsers`): `choices` are the verb names.
    Parser,
}

/// `nargs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nargs {
    /// `None`: exactly one.
    One,
    /// `0`: a flag.
    Zero,
    /// `"?"`: at most one.
    Optional,
    /// `argparse.PARSER`: a verb name and everything after it.
    Parser,
}

/// The `type=` of an argument: the five functions `cli.py` passes, by what they do with a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    /// No `type=`: the text itself.
    Plain,
    /// `int`: `invalid int value: 'x'` when `int(text)` raises.
    Int,
    /// `float`: `invalid float value: 'x'` when `float(text)` raises.
    Float,
    /// `policy.scheme_arg`.
    Scheme,
    /// `cli._dpr_arg`: a whole number from `DPR_MIN` to `DPR_MAX`.
    Dpr,
    /// `cli._viewport_value`: never an argparse error.
    Viewport,
    /// `measure.nth_arg`: never an argparse error.
    Nth,
}

/// One argument of a parser, in the order `add_argument` was called.
#[derive(Debug)]
pub struct Arg {
    /// Option strings in the order given (`-h`, `--help`); empty for a positional.
    pub strings: &'static [&'static str],
    pub dest: &'static str,
    pub action: Action,
    pub nargs: Nargs,
    pub ty: Type,
    pub choices: Option<&'static [&'static str]>,
    pub required: bool,
    pub metavar: Option<&'static str>,
}

/// A mutually exclusive group: indexes into the parser's `args`.
#[derive(Debug)]
pub struct Group {
    pub members: &'static [usize],
    pub required: bool,
}

/// One `ArgumentParser`: the root, a verb or a sub-verb.
#[derive(Debug)]
pub struct ParserDef {
    /// The verb words joined by a space; empty for the root.
    pub path: &'static str,
    /// What argparse prints before `: error:`, `iris` or `iris shoot`.
    pub prog: &'static str,
    /// `format_usage()` at the 80 columns a pipe gets, ending in a newline.
    pub usage: &'static str,
    /// `format_help()` at the pinned 80 columns, ending in a newline: what `-h` and `--help` print on stdout before exit 0 (generated, `help/<path with dashes>.txt`; P8-48c).
    pub help: &'static str,
    pub args: &'static [Arg],
    pub groups: &'static [Group],
}
