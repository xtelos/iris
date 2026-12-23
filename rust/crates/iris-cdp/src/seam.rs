//! The Rust side of a `cdp-rename` source seam for the commands THIS crate sends (P8-40): the frozen Python's `browser.py` names `Target.attachToTarget` in
//! `switch_target`, and a conformance case renames it in the install copy so a real Chrome refuses it. A native handler never reads that copy, so a conformance
//! build (`iris/conformance`, which turns on `conformance-seam` here through `iris-ritual`) is handed the same rename as `IRIS_CONFORMANCE_CDP_RENAME=module=Domain.command`
//! and the one reading that names it honours it. A release build has no such door, and the variable in its environment changes nothing.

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

/// How many events the evidence buffer keeps (`browser._MAX_BUFFERED_EVENTS`: [`crate::log::MAX_ENTRIES`], 4000). A conformance build handed `IRIS_CONFORMANCE_CONSTANT=browser._MAX_BUFFERED_EVENTS=<n>` (the
/// frozen case that swaps that constant in the install copy for 1, P8-47 `st-cli-cut-gif-monitor-buffer-too-small`) keeps `n`; a release build has no such door and always answers the cap.
#[must_use]
pub fn evidence_cap() -> usize {
    #[cfg(feature = "conformance-seam")]
    if let Ok(v) = std::env::var("IRIS_CONFORMANCE_CONSTANT") {
        if let Some(literal) = v.strip_prefix("browser._MAX_BUFFERED_EVENTS=") {
            if let Ok(n) = literal.trim().parse::<usize>() {
                return n;
            }
        }
    }
    crate::log::MAX_ENTRIES
}

#[cfg(test)]
mod tests {
    #[test]
    fn with_no_seam_armed_the_command_is_its_own_name() {
        assert_eq!(super::cdp_method("browser", "Target.attachToTarget"), "Target.attachToTarget");
    }

    #[test]
    fn with_no_seam_armed_the_evidence_buffer_keeps_the_cap() {
        assert_eq!(super::evidence_cap(), crate::log::MAX_ENTRIES);
    }
}
