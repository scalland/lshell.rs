//! Placeholder property-based test target (card D1).
//!
//! Proves `tests/` integration targets link the `lshell_rs` lib crate and the
//! proptest harness runs from phase 1. Real tokenization / config round-trip
//! properties land with the parser and config cards; do not weaken them later.

use proptest::prelude::*;

proptest! {
    #[test]
    fn run_banner_is_versioned(_seed in "[a-z]{0,16}") {
        // Every invocation must exit cleanly with the version banner contract:
        // run() returns the process status (0).
        prop_assert_eq!(lshell_rs::run(), 0);
    }
}
