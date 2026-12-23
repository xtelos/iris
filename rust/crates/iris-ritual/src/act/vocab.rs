//! The vocabulary of the act verbs (`iris/actions_vocab.py`, P8-36): which verbs exist, the step-state words and the keys a step carries.

/// `actions.VERBS`: the verbs iris can perform. Every one of them gates on `check` first.
pub const VERBS: [&str; 12] = ["click", "dblclick", "hover", "type", "press", "clear", "select", "check", "scroll", "contextmenu", "wheel", "drag"];

/// `actions.DIALOG_VERB`: NOT in [`VERBS`] on purpose (it takes no ref and has no gate; its answer is `dialogs::answer_dialog`, P8-37).
pub const DIALOG_VERB: &str = "dialog";

/// `actions.ACT_VERBS`: the thirteen a caller may NAME.
pub const ACT_VERBS: [&str; 13] = ["click", "dblclick", "hover", "type", "press", "clear", "select", "check", "scroll", "contextmenu", "wheel", "drag", "dialog"];

/// `actions.DIALOG_NOT_HELD_STATE`.
pub const DIALOG_NOT_HELD_STATE: &str = "unverified:dialog-not-held";

/// `actions.STEP_KEYS`: every key a step result carries, on EVERY path, in this order.
pub const STEP_KEYS: [&str; 38] = [
    "state", "arm", "verb", "reason", "ref", "locator", "target", "actionable", "url_before", "url_after", "url_changed", "dom_before", "dom_after", "dom_changed", "console_errors",
    "artifact", "detail", "drove_offtree", "drove_pixel", "effect", "humanize", "glide_seconds", "glide_adjusted", "download", "sensitive", "dialog_open", "dialogs", "dropped_events",
    "resolved", "near", "refs_added", "refs_added_total", "refs_removed", "refs_removed_total", "refs_reason", "ref_generation", "opened_pages", "opened_pages_total",
];

/// `actions.OFFTREE_STATE`.
pub const OFFTREE_STATE: &str = "unverified:offtree";
/// `actions.CREDENTIAL_STEP_STATE`.
pub const CREDENTIAL_STEP_STATE: &str = "refused:credential-step";
/// `actions.DIALOG_UNCONFIRMED_STATE`.
pub const DIALOG_UNCONFIRMED_STATE: &str = "unverified:dialog";
/// `actions.HOLD_VERBS`.
pub const HOLD_VERBS: [&str; 2] = ["press", "click"];
/// `actions.RELEASE_FAILED_STATE`.
pub const RELEASE_FAILED_STATE: &str = "unverified:release-failed";
/// `actions.PIXEL_HOLD_REFUSAL`.
pub const PIXEL_HOLD_REFUSAL: &str = "a pixel act cannot be held: a long press needs a target iris can land on and receipt before the button goes down, and a point names none. Use a ref or --role and --name. Nothing was dispatched";
/// `actions.TARGET_GONE`.
pub const TARGET_GONE: &str = "target-gone";
/// `actions.OTHER_TAB`.
pub const OTHER_TAB: &str = "other-tab";
/// `receipt.STATE` (`actions.INTERCEPTED_STATE`).
pub const INTERCEPTED_STATE: &str = "unverified:intercepted";
/// `actions.MOUSE_VERBS`: the verbs whose dispatch moves the browser's real pointer.
pub const MOUSE_VERBS: [&str; 5] = ["click", "dblclick", "hover", "check", "contextmenu"];
/// `actions.PIXEL_VERBS`: the verbs a POINT can carry.
pub const PIXEL_VERBS: [&str; 4] = ["click", "dblclick", "hover", "contextmenu"];
/// `pixel.PIXEL_STATE`.
pub const PIXEL_STATE: &str = "unverified:pixel";
