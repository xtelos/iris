//! iris ships NO profile (owner's ruling, 2026-12-18): the table of shipped profiles (`iris_session::listing::SHIPPED_ROWS`, `iris_session::shipped::PROFILES`) is empty, and
//! every reader that walks "a profile file of that name, else the shipped row" therefore answers from the files alone. Every profile is a
//! file in the user's config directory; this holds the table at empty so a row cannot come back by an edit that no test would notice.

use iris_ritual::plan;
use iris_ritual::servers::DevProfile;
use iris_session::listing::{shipped_row, SHIPPED_ROWS};
use iris_session::localprofiles;

#[test]
fn iris_ships_no_profile_and_every_reader_of_the_table_finds_none() {
    assert!(SHIPPED_ROWS.is_empty(), "a shipped row came back");
    assert!(iris_session::shipped::PROFILES.is_empty(), "a shipped origin came back");
    assert!(shipped_row("demo").is_none());
    assert!(DevProfile::shipped("demo").is_none());
    // the host plan of a box with no profile file walks nothing
    let table = localprofiles::read("/nonexistent/iris-shipped-table/profiles");
    assert!(plan::effective_profiles(&table).is_empty());
}
