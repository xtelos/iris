//! `iris/arms.py`: the `arm` field, the one place a state or verdict becomes a stable arm name.
//!
//! A verdict word is coarse (every `unverified:*` arm reads the verdict `unverified`), so the arm that fired is said
//! as data on every result that carries a `verdict` or a `state`. THE VALUE IS THE ARM'S LABEL EXACTLY AS
//! `docs/phase7/ARM-RANK.md` WRITES IT, never a shortened form: `fail:occluded` and `unverified:occluded` are two arms.
//!
//! * [`Arm::NothingFired`] is a `pass`, or the success of an operation that is not a verdict. It is the answer only
//!   for a word in the success registry, so a state the code starts producing is never nothing by default.
//! * [`Arm::Unknown`] is the answer for a word this table does not know. It serialises as the string `"unknown"`,
//!   NEVER as null: an unlisted non-pass must not read as "no arm fired", which would be a false green one hop
//!   downstream (invariant I-1).
//!
//! THE TYPES MAKE THE WRONG THING FAIL TO COMPILE (invariant I-1):
//!
//! * [`Verdict`] has no `Default` and no conversion from `bool`; only [`Verdict::Pass`] answers `is_pass`.
//! * Every `match` on [`Verdict`], [`State`] and [`Registry`] in this crate is exhaustive, with no `_` arm, so a
//!   variant added without being handled does not build.
//! * Every function that returns a verdict, a state or an arm is `#[must_use]`.
//!
//! ```compile_fail
//! use iris_verdict::Verdict;
//! let _ = Verdict::default(); // no `Default`: there is no verdict to assume
//! ```
//!
//! ```compile_fail
//! use iris_verdict::Verdict;
//! let _: Verdict = true.into(); // no conversion from `bool`: "it worked" is not a verdict
//! ```
//!
//! ```compile_fail
//! use iris_verdict::{Registry, State};
//! // A match on a state that leaves one out does not build (the variant added next time is the same error).
//! fn handled(s: State) -> bool {
//!     match s.registry() {
//!         Registry::Success => true,
//!         Registry::Plain => false,
//!     }
//! }
//! ```

pub use crate::states::{Registry, State, ARM_ORDER};
use crate::value::Value;

/// What a result's `arm` says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[must_use]
pub enum Arm {
    /// Nothing fired: a `pass`, or an operation that succeeded and is not a verdict. JSON `null`.
    NothingFired,
    /// The arm that fired, by its label.
    Named(State),
    /// A word this table does not know. JSON `"unknown"`, never `null`.
    Unknown,
}

/// What the table says of a word that is no arm: the answer for a state it does not know.
pub const UNKNOWN: &str = "unknown";

/// The arm of a `fail:` that `checks.gate` rewrote to `unverified` because its planted-defect fixture is missing.
pub const UNPROVEN_CHECK_ARM: State = State::UnverifiedUnprovenCheck;

/// Keys whose contents are NOT results, so the walk does not enter them (`arms.NOT_RESULT_KEYS`).
pub const NOT_RESULT_KEYS: [&str; 6] = ["unchanged_states", "timeline", "direction", "opened_pages", "downloaded", "downloads"];

impl Arm {
    /// The arm of one known state: nothing fired for a success word, the state itself for every other.
    pub fn of_state(state: State) -> Arm {
        match state.registry() {
            Registry::Success => Arm::NothingFired,
            Registry::Plain | Registry::Judge | Registry::PlainAndJudge | Registry::Step => Arm::Named(state),
        }
    }

    /// `arm_of(state)` for ONE word: `NothingFired`, the arm, or `Unknown`. A bare `unverified` is `Unknown` here: the
    /// verdict word alone does not say which arm, and the judge is where that is known.
    pub fn of_word(word: &str) -> Arm {
        match State::parse(word) {
            Some(state) => Arm::of_state(state),
            None => Arm::Unknown,
        }
    }

    /// The JSON the arm is written as: `None` for `null` (nothing fired), else the label or `"unknown"`.
    #[must_use]
    pub fn wire(self) -> Option<&'static str> {
        match self {
            Arm::NothingFired => None,
            Arm::Named(state) => Some(state.word()),
            Arm::Unknown => Some(UNKNOWN),
        }
    }

    /// The arm as a JSON value.
    pub fn to_value(self) -> Value {
        match self.wire() {
            None => Value::Null,
            Some(word) => Value::Str(word.to_string()),
        }
    }
}

/// What `resolve` says of one dict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Resolution {
    /// The dict carries no `verdict` or `state` string: it is no result (the Python's `NOT_A_RESULT`).
    NotAResult,
    /// The dict is a result and this is its arm.
    Resolved(Arm),
}

fn pair<'a>(items: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    items.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn specific_unverified(have: Option<&Value>) -> Option<State> {
    let word = have?.as_str()?;
    if word.starts_with("unverified:") || word.starts_with("refused:") {
        State::parse(word)
    } else {
        None
    }
}

/// `arms.resolve`: the arm for one result dict. A result carrying a `verdict` and a `state` is read by the WORSE of
/// the two (a flow's `replayed` state beside a `fail:assert` verdict is `fail:assert`). A bare `unverified` keeps the
/// specific arm the dict already carries and is `Unknown` otherwise. Anything that is not a dict is no result.
pub fn resolve(d: &Value) -> Resolution {
    match d {
        Value::Dict(items) => resolve_pairs(items),
        Value::Null | Value::Bool(_) | Value::Int(_) | Value::BigInt(_) | Value::Float(_) | Value::Str(_) | Value::List(_) => {
            Resolution::NotAResult
        }
    }
}

fn resolve_pairs(items: &[(String, Value)]) -> Resolution {
    let words: Vec<&str> = ["verdict", "state"].iter().filter_map(|k| pair(items, k).and_then(Value::as_str)).collect();
    if words.is_empty() {
        return Resolution::NotAResult;
    }
    let mut bare = false;
    for word in words {
        if word == "unverified" {
            bare = true;
            continue;
        }
        let arm = Arm::of_word(word);
        if arm == Arm::NothingFired {
            continue;
        }
        return Resolution::Resolved(arm);
    }
    if bare {
        return Resolution::Resolved(match specific_unverified(pair(items, "arm")) {
            Some(state) => Arm::Named(state),
            None => Arm::Unknown,
        });
    }
    Resolution::Resolved(Arm::NothingFired)
}

/// `arms.stamp`: set `arm` on one result dict AND on every verdict-shaped dict nested in it, in place.
///
/// A dict is a result if it has a string `state` or `verdict`; its `arm` is recomputed from those words as they are
/// NOW, never kept from before. A dict that is no result is untouched, and so are the rows under
/// [`NOT_RESULT_KEYS`]. Idempotent, and iterative (a deep payload cannot overflow the stack).
pub fn stamp(root: &mut Value) {
    let mut stack: Vec<&mut Value> = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            Value::Dict(items) => {
                // Read the words, set the arm, THEN walk the children: the arm's own value is a string or null.
                if let Resolution::Resolved(arm) = resolve_pairs(items) {
                    match items.iter_mut().find(|(k, _)| k == "arm") {
                        Some(slot) => slot.1 = arm.to_value(),
                        None => items.push(("arm".to_string(), arm.to_value())),
                    }
                }
                for (key, child) in items.iter_mut() {
                    if child.is_container() && !NOT_RESULT_KEYS.contains(&key.as_str()) {
                        stack.push(child);
                    }
                }
            }
            Value::List(rows) => stack.extend(rows.iter_mut().filter(|v| v.is_container())),
            Value::Null | Value::Bool(_) | Value::Int(_) | Value::BigInt(_) | Value::Float(_) | Value::Str(_) => {}
        }
    }
}

/// [`stamp`] for the ONE dict it is given, entering nothing: what `_arms.stamp(out)` does to a judged result inside `ritual_verify._verify`, which runs BEFORE the readings are attached,
/// so a reading that carries a `state` (the network's) has no `arm` of its own in the human form. The JSON form stamps the whole tree again at the print boundary ([`stamp`]).
pub fn stamp_top(root: &mut Value) {
    if let Value::Dict(items) = root {
        if let Resolution::Resolved(arm) = resolve_pairs(items) {
            match items.iter_mut().find(|(k, _)| k == "arm") {
                Some(slot) => slot.1 = arm.to_value(),
                None => items.push(("arm".to_string(), arm.to_value())),
            }
        }
    }
}

/// A verdict word (`ritual_judge.VERDICTS`): what a judged result says in its `verdict` key.
///
/// There is no `Default` and no `From<bool>`. `Unverified` is the bare word: the coarse verdict every `unverified:*`
/// arm reads, which is never a pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[must_use]
pub enum Verdict {
    /// `pass`: the one word that is a pass.
    Pass,
    /// `fail:blank`
    FailBlank,
    /// `fail:invisible`
    FailInvisible,
    /// `fail:network`
    FailNetwork,
    /// `fail:console`
    FailConsole,
    /// `fail:remount`
    FailRemount,
    /// `fail:images`
    FailImages,
    /// `fail:overflow`
    FailOverflow,
    /// `fail:occluded`
    FailOccluded,
    /// `fail:unlabeled`
    FailUnlabeled,
    /// `fail:contrast`
    FailContrast,
    /// `unreachable`
    Unreachable,
    /// `fail:status`
    FailStatus,
    /// `unverifiable:hover`: iris structurally cannot see this, which has its own word and is never rounded down.
    UnverifiableHover,
    /// `unverified`: iris could not look. Never a pass.
    Unverified,
}

impl Verdict {
    /// Every verdict word, in `ritual_judge.VERDICTS` order.
    pub const ALL: [Verdict; 15] = [
        Verdict::Pass,
        Verdict::FailBlank,
        Verdict::FailInvisible,
        Verdict::FailNetwork,
        Verdict::FailConsole,
        Verdict::FailRemount,
        Verdict::FailImages,
        Verdict::FailOverflow,
        Verdict::FailOccluded,
        Verdict::FailUnlabeled,
        Verdict::FailContrast,
        Verdict::Unreachable,
        Verdict::FailStatus,
        Verdict::UnverifiableHover,
        Verdict::Unverified,
    ];

    /// The word, as the frozen Python spells it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::FailBlank => "fail:blank",
            Verdict::FailInvisible => "fail:invisible",
            Verdict::FailNetwork => "fail:network",
            Verdict::FailConsole => "fail:console",
            Verdict::FailRemount => "fail:remount",
            Verdict::FailImages => "fail:images",
            Verdict::FailOverflow => "fail:overflow",
            Verdict::FailOccluded => "fail:occluded",
            Verdict::FailUnlabeled => "fail:unlabeled",
            Verdict::FailContrast => "fail:contrast",
            Verdict::Unreachable => "unreachable",
            Verdict::FailStatus => "fail:status",
            Verdict::UnverifiableHover => "unverifiable:hover",
            Verdict::Unverified => "unverified",
        }
    }

    /// The verdict a word names, or `None` (the caller answers `unknown`: never a pass).
    #[must_use]
    pub fn parse(word: &str) -> Option<Verdict> {
        Verdict::ALL.into_iter().find(|v| v.word() == word)
    }

    /// Whether this is a pass: true for [`Verdict::Pass`] and for nothing else.
    #[must_use]
    pub const fn is_pass(self) -> bool {
        match self {
            Verdict::Pass => true,
            Verdict::FailBlank
            | Verdict::FailInvisible
            | Verdict::FailNetwork
            | Verdict::FailConsole
            | Verdict::FailRemount
            | Verdict::FailImages
            | Verdict::FailOverflow
            | Verdict::FailOccluded
            | Verdict::FailUnlabeled
            | Verdict::FailContrast
            | Verdict::Unreachable
            | Verdict::FailStatus
            | Verdict::UnverifiableHover
            | Verdict::Unverified => false,
        }
    }

    /// The state with the same word. `None` only for the bare `unverified`, which the arm table calls `unknown`.
    #[must_use]
    pub const fn state(self) -> Option<State> {
        match self {
            Verdict::Pass => Some(State::Pass),
            Verdict::FailBlank => Some(State::FailBlank),
            Verdict::FailInvisible => Some(State::FailInvisible),
            Verdict::FailNetwork => Some(State::FailNetwork),
            Verdict::FailConsole => Some(State::FailConsole),
            Verdict::FailRemount => Some(State::FailRemount),
            Verdict::FailImages => Some(State::FailImages),
            Verdict::FailOverflow => Some(State::FailOverflow),
            Verdict::FailOccluded => Some(State::FailOccluded),
            Verdict::FailUnlabeled => Some(State::FailUnlabeled),
            Verdict::FailContrast => Some(State::FailContrast),
            Verdict::Unreachable => Some(State::Unreachable),
            Verdict::FailStatus => Some(State::FailStatus),
            Verdict::UnverifiableHover => Some(State::UnverifiableHover),
            Verdict::Unverified => None,
        }
    }
}

#[cfg(test)]
mod stamp_top_tests {
    use super::*;

    #[test]
    fn stamp_top_sets_the_one_dict_s_arm_and_enters_nothing() {
        let mut v = Value::Dict(vec![
            ("verdict".to_string(), Value::Str("fail:blank".into())),
            ("network".to_string(), Value::Dict(vec![("state".to_string(), Value::Str("fail:network".into()))])),
        ]);
        stamp_top(&mut v);
        assert_eq!(v.get("arm"), Some(&Value::Str("fail:blank".into())), "the top dict is stamped");
        assert!(v.get("network").and_then(|n| n.get("arm")).is_none(), "a nested result is not (the readings are attached after the frozen stamp)");
        stamp(&mut v);
        assert!(v.get("network").and_then(|n| n.get("arm")).is_some(), "the full stamp of the print boundary still stamps the tree");
    }
}
