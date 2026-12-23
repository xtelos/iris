//! THE RUST SIDE OF A SOURCE SEAM (`conformance/README.md`, batch 4): a case that edits one line of the frozen Python's install copy (a CDP command renamed
//! so a real Chrome refuses it, a module constant swapped for another literal) cannot reach a native handler, which never reads that copy. A CONFORMANCE
//! build is handed the same edit as an environment variable and the one reading that names it honours it. Both doors are compiled in only with the
//! `conformance-seam` feature: a release build has neither, and `IRIS_CONFORMANCE_*` in its environment changes nothing.
//!
//! * `IRIS_CONFORMANCE_CDP_RENAME=module=Domain.command`: [`cdp_method`] answers `Domain.commandNo` for that module's command.
//! * `IRIS_CONFORMANCE_CONSTANT=module.NAME=literal`: [`constant`] answers the literal for that module's constant (P8-31: `motion.DEFAULT_BYTE_BUDGET`).
//! * `IRIS_CONFORMANCE_FORCED=slots.flock=held`: [`slots_held`] is true, and an open that wants a box-wide browser slot finds EVERY slot held by a stranger (P8-34; the
//!   Rust side of the one `forced` case that rewrites `slots.py`'s `flock` to `EWOULDBLOCK`, `st-cli-session-open-every-slot-is-held`).
//! * `IRIS_CONFORMANCE_FORCED=look.probe=unparseable`: [`look_probe_unparseable`] is true, and `look::describe_at` sends its page-side reading with a stray `)` after it, a script Chrome
//!   cannot parse, so no reading comes back (P8-40; the Rust side of the forced `st-mcp-seam-look-cannot-read-under-a-point`, which edits `look.py`'s probe call the same way).
//! * `IRIS_CONFORMANCE_FORCED=mcp.call=panic:<tool>`: [`panic_in_call`] is true for that tool, and the MCP server panics in the middle of a call that carries a session, after it took the call lease
//!   and before the verb ran (P8-40, the audit's Lead C: a panic must still end the lease, as the frozen server's `finally` does). The frozen Python has no such panic to compare with, so no case
//!   holds it: `rust/crates/iris/tests/mcp_seams.rs` does.
//! * `IRIS_CONFORMANCE_FORCED=live_take.end_for=log-unbuildable` ([`forced_is`], P8-46): the finished log of a take that a CLOSE ends cannot be read back (the frozen case swaps the line that reads
//!   its `steps_total` for a key it does not have), so the close result's `live_take` is `unverified:live-take-lost`. Rust side of `st-mcp-live-take-the-log-cannot-be-built-at-close`.
//! * `IRIS_CONFORMANCE_FORCED=live_take.finish=camera-fails` ([`forced_is`], P8-46): the camera's finish call does not exist (the frozen case renames it), so a stop answers
//!   `unverified:live-take-failed` with `filmed: false`. Rust side of `st-mcp-live-take-the-camera-fails-while-finishing`.
//! * `IRIS_CONFORMANCE_CONSTANT=live_film.FINISH_BOUND_S.stop=0.0` ([`constant`], P8-46): the camera's finish bound for an explicit stop is none, so the chunks spooled so far are kept as a `.partial`
//!   prefix (read by the camera stage). Rust side of `st-mcp-live-take-the-finish-bound-runs-out`.
//! * `IRIS_CONFORMANCE_FORCED=cut.chrome_pass.limit=1` ([`forced_is`], P8-47 stage 3) and `cut.gif=three-frames+...` / `cut.gif.resolver_rule=swapped` (five values, P8-47 stage 4; each of the four compound ones
//!   means "a GIF of three frames AND this one check swapped"): the Chrome pass's wall limit of one second, and the GIF stage's forced checks (`iris-media`'s `cut::gif::FORCED_*`). With
//!   `IRIS_CONFORMANCE_CONSTANT=cut.GIF_TIMEOUT_BASE_S=-1000.0` ([`constant`]) the GIF pass is already behind its clock at the first poll, and `browser._MAX_BUFFERED_EVENTS=1` (read by
//!   `iris_cdp::seam::evidence_cap`) makes the scratch session's evidence buffer overflow.
//! * `IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY=<width>`: [`hold_viewport_reply`] is true for the per-call viewport override of that width, whose reply
//!   is then held BEHIND the dialog event the resize raised (P8-33, the C-10 viewport take-back). This is the Rust side of the Python's forced seam
//!   (`conformance/tools/st7_c10.py`, which edits `Browser._next_raw` in the install copy): a case that wants the order Chrome only sometimes picks arms
//!   it with `env`, and the MCP server of P8-40 reads the SAME door through `emulation::apply_viewport`, so `st-mcp-seam-viewport-reply-trails-the-dialog-it-raised`
//!   (owner P8-40) replays against Rust with one `env` line and no install copy.

/// The command a module sends: `method`, or `<method>No` (a command Chrome has no word for) when a conformance build was handed the rename.
#[must_use]
pub fn cdp_method(module: &str, method: &str) -> String {
    #[cfg(feature = "conformance-seam")]
    if std::env::var("IRIS_CONFORMANCE_CDP_RENAME").is_ok_and(|v| v == format!("{module}={method}")) {
        return format!("{method}No");
    }
    let _ = module;
    method.to_string()
}

/// Does every slot of the box-wide browser pool read as held by a stranger? Always `false` in a release build.
#[must_use]
pub fn slots_held() -> bool {
    #[cfg(feature = "conformance-seam")]
    if std::env::var("IRIS_CONFORMANCE_FORCED").is_ok_and(|v| v == "slots.flock=held") {
        return true;
    }
    false
}

/// Does `look` at a point send a script Chrome cannot parse? Always `false` in a release build.
#[must_use]
pub fn look_probe_unparseable() -> bool {
    #[cfg(feature = "conformance-seam")]
    if std::env::var("IRIS_CONFORMANCE_FORCED").is_ok_and(|v| v == "look.probe=unparseable") {
        return true;
    }
    false
}

/// Is the reply to the per-call viewport override of this width held behind the dialog event it raised? Always `false` in a release build.
#[must_use]
pub fn hold_viewport_reply(width: i64) -> bool {
    #[cfg(feature = "conformance-seam")]
    if let Ok(v) = std::env::var("IRIS_CONFORMANCE_HOLD_VIEWPORT_REPLY") {
        return v.trim().parse::<i64>().is_ok_and(|w| w == width);
    }
    let _ = width;
    false
}

/// Does the MCP server panic inside a call to `tool` that holds a session's lease? Always `false` in a release build.
#[must_use]
pub fn panic_in_call(tool: &str) -> bool {
    #[cfg(feature = "conformance-seam")]
    if std::env::var("IRIS_CONFORMANCE_FORCED").is_ok_and(|v| v == format!("mcp.call=panic:{tool}")) {
        return true;
    }
    let _ = tool;
    false
}

/// Is the forced edit named `what` (`recorder.stop=throws`, `recorder.stop=did-not-stop`, `recorder.chunk=not-an-mp4`: P8-44) armed? Always `false` in a release build.
#[must_use]
pub fn forced_is(what: &str) -> bool {
    #[cfg(feature = "conformance-seam")]
    if std::env::var("IRIS_CONFORMANCE_FORCED").is_ok_and(|v| v == what) {
        return true;
    }
    let _ = what;
    false
}

/// The literal a conformance build was handed for `module.NAME`, or `None` (always `None` in a release build).
#[must_use]
pub fn constant(module: &str, name: &str) -> Option<String> {
    #[cfg(feature = "conformance-seam")]
    if let Ok(v) = std::env::var("IRIS_CONFORMANCE_CONSTANT") {
        let want = format!("{module}.{name}=");
        if let Some(literal) = v.strip_prefix(&want) {
            return Some(literal.to_string());
        }
    }
    let _ = (module, name);
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_no_seam_armed_nothing_changes() {
        // the variables are not set in a plain test run
        assert_eq!(cdp_method("motion", "Page.startScreencast"), "Page.startScreencast");
        assert_eq!(constant("motion", "DEFAULT_BYTE_BUDGET"), None);
        assert!(!hold_viewport_reply(390));
    }
}
