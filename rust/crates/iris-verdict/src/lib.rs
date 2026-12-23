//! `iris-verdict`: the verdict and state enums, the arm table and stamp, the one escape for page-derived text, the
//! credential scrub in every escaped form, and finite-checked numerics. No I/O, no dependencies (P8-16).
//!
//! It is the port of five frozen Python modules, and the frozen Python is the oracle for every answer: `arms`,
//! `numeric`, `text`, `producers` and `withhold`. SPEC invariants carried here:
//!
//! * **I-1, never a false green.** [`Verdict`] has no default and no conversion from `bool`; every match on a verdict,
//!   state or registry is exhaustive, so a new state that is not handled does not compile; an unknown state is
//!   `"unknown"` and never `null`.
//! * **I-5, a credential never reaches a reason.** [`withhold::scrub`] removes every escaped form of a secret, in any
//!   case; [`text`]'s escapes return a type only they can build.
//! * **I-11, validate and clamp every caller-chosen numeric, non-finite first.** [`numeric`]'s results can be built only
//!   through the finite check.
//!
//! A string is a sequence of Unicode scalar values (a Rust `str`), where the Python's can also hold a lone surrogate.
//! The Unicode behaviours of the frozen Python 3.10 (printability, whitespace, case mapping, `re`'s case-insensitive
//! match) are reproduced from tables measured off that interpreter (`unicode_tables`), not from Rust's own.

pub mod arms;
pub mod numeric;
pub mod producers;
pub mod pystr;
pub mod standin;
pub mod states;
pub mod text;
pub mod unicode_tables;
pub mod userinfo;
pub mod value;
pub mod withhold;

pub use arms::{resolve, stamp, Arm, Resolution, Verdict};
pub use states::{Registry, State, ARM_ORDER};
pub use text::Escaped;
pub use value::Value;
