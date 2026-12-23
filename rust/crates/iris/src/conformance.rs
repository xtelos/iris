//! The row-scoped routing table: the one door only a CONFORMANCE build has (SPEC "Routing, and the proof of who answered").
//!
//! The shipped table keeps a verb on Python until the row that completes it. A row before that still has cases of its own
//! that the Rust must answer (a refusal before any browser starts), so the harness hands the binary a table for the run:
//! `IRIS_ROUTE_TABLE`, read by [`crate::table_for_build`] only when the crate is built with the `conformance` feature. A
//! release build never reads it, and `tests/conformance_door.rs` proves both halves with the real binaries.
//!
//! The value is a comma list of `PATH=HANDLER` or `PATH=HANDLER:FLAG+FLAG`:
//!
//! * `PATH` is a parser path with `/` for the space (`shoot`, `session/open`), `(root)` for the root parser, or `*` for
//!   every parser.
//! * `HANDLER` is `python`, `shoot` (P8-27: the one-shot's early answers, native; a page that is reached stops at a named non-pass), `usage` (the front answers this parser's usage errors; a clean parse still goes to Python) or
//!   `fail` (a native entry that fails, for the control that a native failure is never retried in Python).
//! * `FLAG+FLAG` is the native flag set (`--json+--url`); without it every flag is native.
//!
//! An entry that names no parser is ignored, silently, and the verb stays where it was. That is the point: a misspelt
//! verb in the table is a table that does nothing, and only the stamp (`python`, where the row needs `rust`) shows it.

use crate::grammar::PARSERS;
use crate::route::{Handler, Route, Table};

/// The name `IRIS_ROUTE_TABLE` gives the root parser.
pub const ROOT: &str = "(root)";

fn route_of(handler: &str, flags: Option<Vec<String>>) -> Option<Route> {
    match handler {
        "python" => Some(Route::Python),
        "usage" => Some(Route::Native { flags, handler: Handler::Usage }),
        "fail" => Some(Route::Native { flags, handler: Handler::ForcedFailure }),
        "shoot" => Some(Route::Native { flags, handler: Handler::Shoot }),
        "mcp" => Some(Route::Native { flags, handler: Handler::Mcp }),
        _ => None,
    }
}

/// The shipped table with the entries of `spec` applied in order. Entries that do not parse, name a handler that does
/// not exist or name no parser change nothing.
#[must_use]
pub fn table_from_spec(spec: &str) -> Table {
    let mut table = Table::shipped();
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let Some((path, rest)) = entry.split_once('=') else { continue };
        if path.is_empty() {
            continue;
        }
        let (handler, flags) = match rest.split_once(':') {
            Some((h, f)) => (h, Some(f.split('+').filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>())),
            None => (rest, None),
        };
        let Some(route) = route_of(handler, flags) else { continue };
        if path == "*" {
            for p in PARSERS {
                table.set(p.path, route.clone());
            }
        } else {
            let real = if path == ROOT { String::new() } else { path.replace('/', " ") };
            table.set(&real, route);
        }
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_is_native_in_the_shipped_table_and_an_entry_can_hand_it_back_to_the_python() {
        // D-16 (P8-46): the shipped entry is the Rust server; the row-scoped table may still say `mcp=python`, which is how a run of the frozen server beside it is made
        assert_eq!(Table::shipped().get("mcp"), Some(&Route::Native { flags: None, handler: Handler::Mcp }));
        assert_eq!(table_from_spec("mcp=mcp").get("mcp"), Table::shipped().get("mcp"));
        assert_eq!(table_from_spec("mcp=python").get("mcp"), Some(&Route::Python));
        assert_eq!(table_from_spec("*=python").get("mcp"), Some(&Route::Python));
    }

    #[test]
    fn an_entry_sets_one_verb() {
        let t = table_from_spec("ports=usage");
        assert_eq!(t.get("ports"), Some(&Route::Native { flags: None, handler: Handler::Usage }));
        // every other entry is the shipped one
        assert_eq!(t.get("media remux"), Table::shipped().get("media remux"));
        assert_eq!(t.get(""), Table::shipped().get(""));
        assert_eq!(t.get(""), Some(&Route::Native { flags: None, handler: Handler::Usage }), "the shipped root is native since P8-48c stage 2");
    }

    #[test]
    fn a_star_sets_every_parser_and_a_later_entry_overrides() {
        let t = table_from_spec("*=usage,shoot=python");
        assert_eq!(t.get("shoot"), Some(&Route::Python));
        assert_eq!(t.get("session open"), Some(&Route::Native { flags: None, handler: Handler::Usage }));
        assert_eq!(t.get(""), Some(&Route::Native { flags: None, handler: Handler::Usage }));
    }

    #[test]
    fn the_root_and_a_sub_verb_have_their_spellings() {
        let t = table_from_spec("(root)=usage,session/open=usage");
        assert_eq!(t.get(""), Some(&Route::Native { flags: None, handler: Handler::Usage }));
        assert_eq!(t.get("session open"), Some(&Route::Native { flags: None, handler: Handler::Usage }));
    }

    #[test]
    fn a_flag_set_is_kept() {
        let t = table_from_spec("shoot=usage:--json+--url");
        assert_eq!(
            t.get("shoot"),
            Some(&Route::Native { flags: Some(vec!["--json".to_string(), "--url".to_string()]), handler: Handler::Usage })
        );
    }

    #[test]
    fn a_misspelt_verb_changes_nothing() {
        let t = table_from_spec("shoots=usage,sweeps=fail");
        for p in PARSERS {
            assert_eq!(t.get(p.path), crate::route::Table::shipped().get(p.path), "{:?}", p.path);
        }
    }

    #[test]
    fn a_malformed_entry_or_handler_changes_nothing() {
        let t = table_from_spec("shoot,ports=teleport,=usage, ,doctor");
        for p in PARSERS {
            assert_eq!(t.get(p.path), crate::route::Table::shipped().get(p.path), "{:?}", p.path);
        }
    }
}
