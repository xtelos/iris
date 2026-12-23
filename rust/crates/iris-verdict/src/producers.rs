//! `iris/producers.py`: the registry of every place page-derived text becomes a sentence.
//!
//! WHAT PORTS AND WHAT IS RETIRED. The Python module is a LIST of Python functions (`('iris/observe.py',
//! '_display_name')` and 400 more) that `tests/test_producers.py` checks against an `ast` walk of the Python source, so
//! that a new function printing a page string cannot arrive unclassified. A list of Python function names has no
//! meaning in a Rust tree, and a source walk is the weaker tool: it can be blind to a shape it was not written for.
//! The Rust replacement is the type. The escapes in [`crate::text`] return [`crate::Escaped`], which only that module
//! can build, so a sink that takes `&Escaped` cannot be handed a raw page string, and a producer that forgot to
//! escape does not type-check. Each such door is therefore a compile fact instead of a registry row.
//!
//! What is kept is the VOCABULARY the Python seeds its census with, because the Rust rows that port the producers
//! (`iris-observe`, `iris-ritual`) need the same words to know which result keys carry page text. A test replays the
//! Python's own sets and compares them (`tests/differential.rs`, the `constants` section).

/// The four escapes of `iris/text.py` (`producers.ESCAPES`), as a closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Escape {
    /// `text.printable`
    Printable,
    /// `text.listing`
    Listing,
    /// `text.flat`
    Flat,
    /// `text.bounded_listing`
    BoundedListing,
}

impl Escape {
    /// Every escape.
    pub const ALL: [Escape; 4] = [Escape::Printable, Escape::Listing, Escape::Flat, Escape::BoundedListing];

    /// The name the Python module gives it (`text.<name>`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Escape::Printable => "printable",
            Escape::Listing => "listing",
            Escape::Flat => "flat",
            Escape::BoundedListing => "bounded_listing",
        }
    }
}

/// Dict keys whose value is page text (`producers.PAGE_KEYS`).
pub const PAGE_KEYS: [&str; 29] = [
    "name",
    "text",
    "title",
    "label",
    "message",
    "url",
    "description",
    "alt",
    "src",
    "landed_on",
    "by",
    "received_by",
    "covered_by",
    "errorText",
    "suggestedFilename",
    "final_url",
    "initial_url",
    "editable_text",
    "offtree_text",
    "handler",
    "caption",
    "tag",
    "id",
    "color",
    "role",
    "value",
    "header",
    "fields",
    "failure",
];

/// Parameter names that carry page text into a function that prints it (`producers.PAGE_PARAMS`).
pub const PAGE_PARAMS: [&str; 13] =
    ["name", "text", "title", "label", "message", "url", "landed_on", "alt", "src", "filename", "said", "tag", "description"];

/// Calls whose result is read from the page (`producers.SOURCE_CALLS`).
pub const SOURCE_CALLS: [&str; 5] = ["probe", "evaluate", "evaluate_raw", "evaluate_with", "_on_element"];
