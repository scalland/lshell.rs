//! T1 — integration tests for the config parse module (P2): the G2
//! parse-shape semantics of `lshell.conf`.
//!
//! Seeded from upstream's pytest config tests. Scope (round-1 review):
//! parse shape and malformed input ONLY — section header forms
//! (`[global]` / `[default]` / `[grp:x]` / `[username]`), the
//! `key : value` line syntax, and clean `Err` on malformed input.
//! Precedence (`user > group > default`) and `+`/`-` list-edit semantics
//! are resolved in P5 (phase 3) and asserted by T13, never here.
//!
//! Every malformed expectation is byte-matched against the message text
//! recorded from the ORIGINAL (Python 3.12 `configparser`, the parser
//! lshell 0.11.1 uses), mirroring the parity corpus rendering, so these
//! assertions double as a lightweight tripwire if the port drifts.
//!
//! Run: cargo test --test config_sections

use std::fs;
use std::path::Path;

use lshell_rs::config::parse::{parse_config, ParseError, ParseErrorKind, RawConfig};

const FIXTURES: &str = "tests/fixtures/config";

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURES).join(name);
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("fixture {} unreadable: {e}", path.display()))
}

/// Parse a fixture under its file name as source, exactly like the
/// recorder did (`While reading from '<name>' ...` in error messages).
fn parse_fixture(name: &str) -> Result<RawConfig, ParseError> {
    let content = fixture(name);
    parse_config(name, &content)
}

// ---- parse shape: section headers ------------------------------------

#[test]
fn all_four_header_forms_become_ordered_sections() {
    // [global], [default], [grp:x], [Grp:x] and [username] are all
    // recognised; [default] is special (defaults bucket, not a section),
    // section names keep their case, sections keep file order.
    let config = parse_fixture("full_shape.conf").expect("full_shape.conf must parse");
    let names: Vec<&str> = config.sections().iter().map(|s| s.name()).collect();
    assert_eq!(names, ["global", "default", "grp:wheel", "Grp:Admins", "alice"]);
    for name in ["global", "grp:wheel", "Grp:Admins", "alice"] {
        assert!(config.get_section(name).is_some(), "missing section {name}");
    }
}

#[test]
fn default_section_fills_defaults_bucket_not_sections() {
    // Upstream configparser: [DEFAULT] entries go to the defaults bucket,
    // `sections()` never lists it, and `[default]` (lowercase) is an
    // ordinary section here because the special name is exactly "DEFAULT".
    let config = parse_fixture("full_shape.conf").expect("full_shape.conf must parse");
    assert!(
        config.get_section("default").is_some(),
        "lowercase [default] is an ordinary section, not the defaults bucket"
    );
    // The fixture's [default] section carries `timeout = 30`; the real
    // defaults bucket (from an uppercase [DEFAULT] header) stays empty.
    assert!(config.defaults().is_empty());
    let default_sec = config.get_section("default").expect("[default] present");
    assert_eq!(default_sec.get("timeout").as_deref(), Some("30"));
}

#[test]
fn uppercase_default_header_fills_the_defaults_bucket() {
    // Parse shape only: `[DEFAULT]` (exact case) fills `defaults()`,
    // is not listed by `sections()`, and may repeat without error.
    let content = "[DEFAULT]\nhome : /home\nwork : /work\n[DEFAULT]\nextra : /tmp\n[global]\nallowed : ls\n";
    let config = parse_config("default-bucket.conf", content).expect("must parse");
    let names: Vec<&str> = config.sections().iter().map(|s| s.name()).collect();
    assert_eq!(names, ["global"], "[DEFAULT] is never a section");
    let defaults: Vec<(&str, String)> = config
        .defaults()
        .iter()
        .map(|it| (it.key(), it.value()))
        .collect();
    assert_eq!(
        defaults,
        [("home", "/home".to_string()), ("work", "/work".to_string()), ("extra", "/tmp".to_string())]
    );
}

// ---- parse shape: `key : value` line syntax --------------------------

#[test]
fn colon_lines_split_key_value_with_trimming_and_lowercased_keys() {
    // OPTCRE `(?P<option>.*?)\s*[:=]\s*(?P<value>.*)$`: split at the
    // first delimiter, rstrip the key, strip the value; keys are
    // lowercased (optionxform = str.lower), values keep their case.
    let config = parse_fixture("full_shape.conf").expect("full_shape.conf must parse");
    let global = config.get_section("global").expect("global present");
    assert_eq!(global.get("allowed").as_deref(), Some("ls, cat, pwd"));
    assert_eq!(global.get("loglevel").as_deref(), Some("1"));
    // "Allowed" (mixed case in the file) folds to the key "allowed".
    let alice = config.get_section("alice").expect("alice present");
    assert_eq!(alice.get("allowed").as_deref(), Some("ls"));
    assert!(alice.get("Allowed").is_none(), "keys must be lowercased");
}

#[test]
fn equals_delimiter_and_empty_values_parse_clean() {
    // The `=` delimiter is accepted with the same semantics, and an
    // empty value after the delimiter is a legal (empty) value.
    let content = "[global]\npath = /usr/bin\nempty :\n";
    let config = parse_config("equals.conf", content).expect("must parse");
    let global = config.get_section("global").expect("global present");
    assert_eq!(global.get("path").as_deref(), Some("/usr/bin"));
    assert_eq!(global.get("empty").as_deref(), Some(""));
}

// ---- malformed input: clean Err, never a panic ------------------------

#[test]
fn option_line_before_any_header_is_missing_section_header() {
    let err = parse_fixture("malformed_no_header.conf").expect_err("must be Err");
    assert_eq!(err.kind(), ParseErrorKind::MissingSectionHeader);
    assert_eq!(
        err.message(),
        "File contains no section headers.\nfile: 'malformed_no_header.conf', line: 1\n'allowed : ls\\n'"
    );
}

#[test]
fn duplicate_section_is_rejected_with_upstream_message() {
    let err = parse_fixture("malformed_dup_section.conf").expect_err("must be Err");
    assert_eq!(err.kind(), ParseErrorKind::DuplicateSection);
    assert_eq!(
        err.message(),
        "While reading from 'malformed_dup_section.conf' [line  3]: section 'global' already exists"
    );
}

#[test]
fn duplicate_option_folds_case_then_rejects() {
    // "A" folds to the key "a", so it collides with the earlier "a":
    // duplicate detection happens on the folded key.
    let err = parse_fixture("malformed_dup_option.conf").expect_err("must be Err");
    assert_eq!(err.kind(), ParseErrorKind::DuplicateOption);
    assert_eq!(
        err.message(),
        "While reading from 'malformed_dup_option.conf' [line  3]: option 'a' in section 'global' already exists"
    );
}

#[test]
fn delimiterless_line_is_a_parsing_error_listing_the_line() {
    let err = parse_fixture("malformed_bad_line.conf").expect_err("must be Err");
    assert_eq!(err.kind(), ParseErrorKind::Parsing);
    assert_eq!(
        err.message(),
        "Source contains parsing errors: 'malformed_bad_line.conf'\n\t[line  3]: 'badline here\\n'"
    );
}

#[test]
fn empty_source_is_an_empty_config_not_an_error() {
    let config = parse_config("empty.conf", "").expect("empty source must parse");
    assert!(config.is_empty());
    assert!(config.sections().is_empty());
    assert!(config.defaults().is_empty());
}