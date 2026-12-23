//! `profiles.resolve_once(repo, url)` for the verbs that take a target (P8-39): the sandbox a run names, resolved ONCE before a browser or a socket exists.
//!
//! The frozen `cli.run_verb` wraps every verb in it, so `--repo remote-demo@p5` and a `--url` on the remote host's name are resolved from `sandboxes.json` first, and a name that cannot
//! resolve, a `--url` that is not exactly the named sandbox's origin, or a remote-host url no entry claims is `SandboxError` (printed by `cli.main` as [`crate::serve::sandbox_refusal`],
//! exit 1, never the shipped profile it was derived from). Until P8-39 these names went whole to the Python because the sign-in was not ported; the REFUSALS carry the Python's state and
//! exit, and its sentences except for how they name the remote host (`conformance/ALLOWED-DIFFERENCES.md`; the `bt-sbx-*` verify cases and the `st-sur-look-*` pair are the control).
//!
//! **THIS RESOLUTION APPLIES NO PIN** (it said it did until the security audit of P8-39, F1, measured `recorded` and `visual-match` over Chrome's own error page). What it returns is used for the
//! refusals and for [`url_for`] only; no door passes it to a browser. The pin of D-14 (the private certificate store, the leaf check on every document load and the reach policy) is taken by
//! the LAUNCH, from the plan the launch builds: `iris_ritual::sandbox::plan_run` sets `Plan::pin` with the resolver rule, and `iris_ritual::sandbox_pin::arm` turns it into the store and the
//! check, in each of the three places that spawn a browser (verify and shoot, `Host::open` for `session open`, `observe`, `look` and `measure`, and `open_for_session` for `baseline`).
//! `iris-ritual/tests/sandbox_pin_launches.rs` fails when a launch is added that does not, and `iris/tests/sandbox_pin_doors.rs` runs every door against a real browser.

use iris_script::sandboxes::{self, Resolved, Sandbox};

/// `_resolve_sandbox_once(repo, url)`: the sandbox this run pins, `None` when it names none, or the `SandboxError`'s sentence.
///
/// # Errors
/// The sentence of the `SandboxError` the Python raises (the caller prints it with `sandbox_refusal`).
pub(crate) fn resolve_once(repo: Option<&str>, url: Option<&str>, sandboxes_file: &str) -> Result<Option<Sandbox>, String> {
    let mut pin: Option<Sandbox> = None;
    if let Some(repo) = repo.filter(|r| r.contains('@')) {
        match sandboxes::resolve(repo, sandboxes_file).map_err(|e| e.0)? {
            Resolved::Found(sbx) => pin = Some(sbx),
            Resolved::NotASandbox => {}
        }
    }
    let url = url.filter(|u| !u.is_empty());
    match (&pin, url) {
        (Some(sbx), Some(url)) => iris_ritual::sandbox::require_origin(sbx, url).map_err(|e| e.0)?,
        (None, Some(url)) => {
            pin = iris_ritual::sandbox::for_url(url, None, sandboxes_file).map_err(|e| e.0)?;
            if let Some(sbx) = &pin {
                iris_ritual::sandbox::require_origin(sbx, url).map_err(|e| e.0)?;
            }
        }
        _ => {}
    }
    Ok(pin)
}

/// `profiles.url_for(sandbox copy, route)`: the base profile's scheme and host (shipped or a profile file: the sandbox carries both; the app and its certificate expect the name) on the sandbox's port, which is always emitted.
#[must_use]
pub(crate) fn url_for(sbx: &Sandbox, route: &str) -> String {
    let path = if route.starts_with('/') { route.to_string() } else { format!("/{route}") };
    format!("{}://{}:{}{path}", sbx.base_scheme, sbx.base_host, sbx.port)
}
