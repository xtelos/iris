//! The shipped facts a profile file and a session listing are judged against: the (empty) table of shipped profiles, the local host names, the device names, and the
//! roles a readiness condition may name.
//!
//! A COPY of what the frozen Python held (`emulation.DEVICES`, `locators.READABLE_ROLES`, `presence` limits). The Python tree is deleted (cutover), so this file is the source.

/// A shipped profile, as far as origin resolution and shadowing read one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shipped {
    pub name: &'static str,
    pub host: &'static str,
    pub port: u32,
}

/// The shipped profiles, in table order: NONE. iris ships no profile; every profile is a file in the user's config directory,
/// `~/.config/iris/profiles/<name>.json`. The type and the table stay because every reader of a profile walks "a file of that name, else the shipped row" and an empty
/// table makes the second half a no-op without touching a dozen call sites.
pub const PROFILES: &[Shipped] = &[];

/// `profiles.LOCAL_HOSTS`.
pub const LOCAL_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1"];

/// `emulation.DEVICES`, the names of the closed table.
pub const DEVICES: &[&str] = &["ipad-mini", "iphone-15", "iphone-se", "pixel-8"];

/// `locators.READABLE_ROLES`.
pub const READABLE_ROLES: &[&str] = &[
    "DisclosureTriangle", "alertdialog", "banner", "button", "checkbox", "combobox", "complementary", "contentinfo", "dialog",
    "disclosure triangle", "form", "heading", "link", "listbox", "main", "menuitem", "menuitemcheckbox", "menuitemradio", "navigation",
    "radio", "region", "search", "searchbox", "slider", "spinbutton", "switch", "tab", "textbox", "treeitem",
];

/// `presence.MAX_TEXT`, `MAX_NAME`, `MAX_NTH`.
pub const MAX_TEXT: usize = 200;
pub const MAX_NAME: usize = 200;
pub const MAX_NTH: i64 = 99;

/// `profiles.is_remote`: a host that is not one of the local ones.
#[must_use]
pub fn is_remote_host(host: &str) -> bool {
    !LOCAL_HOSTS.contains(&host.trim().to_lowercase().as_str())
}
