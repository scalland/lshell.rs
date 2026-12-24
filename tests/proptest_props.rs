//! Property-based test target (card T10, gate Q6): parser + config parse
//! invariants — the file gate Q6 runs (`cargo test --locked --test proptest_props`).
//!
//! Scope (per card T10 and the round-2 review split): parse-level
//! invariants over P2 (config parse) and P3 (parser) ONLY. The ±
//! list-edit order-independence property asserts the RESOLVED policy
//! and lives in T13 (phase 4, after P5) — never add it here.
//!
//! The properties, all with shrinking-friendly generators (plain regex
//! character classes and `vec`/`oneof` combinators; proptest shrinks
//! these natively, no custom `prop_filter` rejection loops):
//!
//! G1 (parser, `src/parser.rs`):
//!   * `tokenize_round_trip_lossless` — arbitrary non-empty printable
//!     ASCII words, shlex-quoted into one command line, survive
//!     `parser::parse` with zero loss: one segment, tokens equal the
//!     original words in order (quotes removed, escapes resolved,
//!     per Python-shlex semantics via the `shlex` crate).
//!   * `parse_is_total_never_panics` — arbitrary input (any chars,
//!     including controls and non-ASCII) never panics; `Ok` always
//!     carries at least one segment and a total `validate()`; `Err`
//!     always has a non-empty message.
//!   * `clean_input_is_idempotent_control_free` — upstream `_clean_input`
//!     strips every char < 0x20 except `\n`, `\r`, `\t`, and is idempotent.
//!
//! G2 (config parse, `src/config/parse.rs`):
//!   * `config_parse_is_total_never_panics` — generated valid/invalid
//!     config documents always yield either `Err` with a non-empty
//!     message or `Ok` with a `RawConfig` honouring the parse-level
//!     invariants (keys lowercased per `optionxform = str.lower`,
//!     distinct section names); no panic, ever.
//!   * `parse_sources_single_matches_parse_config` — `parse_sources`
//!     over one source is identical to `parse_config` of that source.
//!
//! Deterministic smoke pins accompany the properties so a reviewer can
//! see the intent without reading the generators.

use proptest::prelude::*;

use lshell_rs::config::parse;
use lshell_rs::parser;

// ---------------------------------------------------------------------------
// G1 — parser properties
// ---------------------------------------------------------------------------

/// One shlex-round-trippable word: non-empty printable ASCII (the only
/// characters the ported grammar accepts, src/parser.rs `is_grammar_char`).
/// The character-class regexes shrink natively in proptest.
fn word_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // plain word characters
        "[A-Za-z0-9_.@/%+=:-]{1,16}",
        // shell metacharacters / quotes / spaces: the interesting cases
        "[ !\"#$%&'()*;<=>?\\^`{|]~]{1,12}",
        // any printable ASCII, arbitrary mix
        "[\\u{20}-\\u{7e}]{1,20}",
    ]
}

/// A command line built from 1..=8 words, each quoted per shlex so the
/// round-trip is lossless by construction (`shlex::try_quote` is the exact
/// inverse of `shlex::split` on POSIX, which is what the parser's
/// `tokenize_words` uses).
fn quoted_command_line() -> impl Strategy<Value = (String, Vec<String>)> {
    prop::collection::vec(word_strategy(), 1..=8).prop_map(|words| {
        // shlex::try_quote only fails on NUL bytes; the generator never
        // produces them (printable ASCII only).
        let line = words
            .iter()
            .map(|w| shlex::try_quote(w).expect("no NUL in generated words").into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        (line, words)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// G1: arbitrary command lines round-trip through shlex-style
    /// tokenization without loss.
    #[test]
    fn tokenize_round_trip_lossless(qw in quoted_command_line()) {
        let (line, words) = qw;
        let ast = parser::parse(&line)
            .unwrap_or_else(|e| panic!("quoted round-trip line {line:?} must parse, got {e}"));
        prop_assert_eq!(ast.segments.len(), 1, "one segment for {:?}", line);
        let tokens = &ast.segments[0].command.tokens;
        prop_assert_eq!(tokens, &words, "token text must survive the round trip for {:?}", line);
        prop_assert!(ast.segments[0].command.redirect.is_none());
        prop_assert!(!ast.segments[0].command.background);
        prop_assert!(!ast.trailing_semicolon);
    }

    /// G1: parsing is total — no panics on any input; every outcome is
    /// well-formed (`Ok` has ≥1 segment and `validate()` is total; `Err`
    /// carries a non-empty message). The clean_input contract (control
    /// characters stripped except `\n`/`\r`/`\t`, idempotent) is checked
    /// here too, over the same dense-control generator.
    #[test]
    fn parse_is_total_never_panics(
        input in prop::collection::vec(any::<char>(), 0..40).prop_map(|cs| cs.into_iter().collect::<String>()),
    ) {
        // clean_input contract: everything < 0x20 except \n \r \t is gone.
        let cleaned = parser::clean_input(&input);
        for c in cleaned.chars() {
            prop_assert!(c >= ' ' || c == '\n' || c == '\r' || c == '\t');
        }
        // Idempotent: cleaning twice changes nothing.
        let recleaned = parser::clean_input(&cleaned);
        prop_assert_eq!(&recleaned, &cleaned);

        match parser::parse(&input) {
            Ok(ast) => {
                prop_assert!(!ast.segments.is_empty(), "Ok must carry ≥1 segment");
                for seg in &ast.segments {
                    if seg.command.tokens.is_empty() {
                        // Comment-only shells ("#" lines): both the port
                        // (shlex crate) and the pinned original (Python
                        // shlex.split's default commenters) strip '#'
                        // comments, and the cmdloop silently ignores the
                        // emptied line (verified side-by-side against the
                        // original). Well-formed here means: no redirect
                        // and no background marker riding along.
                        prop_assert!(
                            seg.command.redirect.is_none(),
                            "wordless segment must not carry a redirect for {:?}",
                            input
                        );
                        prop_assert!(
                            !seg.command.background,
                            "wordless segment must not be backgrounded for {:?}",
                            input
                        );
                    } else {
                        let _ = seg.command.name();
                        let _ = seg.command.args();
                    }
                }
                // validate() is total over the produced AST.
                let _ = ast.validate();
            }
            Err(e) => {
                prop_assert!(!e.to_string().is_empty(), "Err must carry a message");
            }
        }
    }

    /// G1: clean_input strips control characters and preserves the
    /// allowed whitespace exactly (dedicated generator: dense in
    /// control characters, distinct from the parse-totality prop by
    /// asserting the exact surviving set, char by char).
    #[test]
    fn clean_input_is_idempotent_control_free(
        input in prop::collection::vec(any::<char>(), 0..24).prop_map(|cs| cs.into_iter().collect::<String>()),
    ) {
        let once = parser::clean_input(&input);
        let twice = parser::clean_input(&once);
        prop_assert_eq!(&twice, &once);
        // No disallowed character survives, and the allowed whitespace
        // (\n, \r, \t) that the input carried is preserved exactly.
        for c in once.chars() {
            prop_assert!(c >= ' ' || c == '\n' || c == '\r' || c == '\t');
        }
        let kept: usize = input.chars().filter(|c| matches!(c, '\n' | '\r' | '\t')).count();
        let seen: usize = once.chars().filter(|c| matches!(c, '\n' | '\r' | '\t')).count();
        prop_assert_eq!(seen, kept);
    }
}

/// Deterministic pin for the round-trip property: quoting, not the raw
/// text, is the carrier; a `&&` inside single quotes must stay one word.
#[test]
fn round_trip_protected_operators_is_one_word() {
    let line = format!(
        "{} {}",
        shlex::try_quote("echo").expect("no NUL"),
        shlex::try_quote("a && b | c ; d").expect("no NUL"),
    );
    let ast = parser::parse(&line).expect("fully quoted line must parse");
    assert_eq!(ast.segments.len(), 1);
    assert_eq!(ast.segments[0].command.tokens, vec!["echo", "a && b | c ; d"]);
}

/// Deterministic pin for totality on hostile input: non-ASCII and
/// unterminated constructs are clean `Err`s, never panics.
#[test]
fn parse_rejects_non_ascii_cleanly() {
    assert!(parser::parse("echo naïve").is_err());
    assert!(parser::parse("echo \u{7f}").is_err());
    assert!(parser::parse("").unwrap_err() == parser::ParseError::Empty);
    assert!(parser::parse("   \t ").unwrap_err() == parser::ParseError::Empty);
}

// ---------------------------------------------------------------------------
// G2 — config parse properties
// ---------------------------------------------------------------------------

/// One generated `lshell.conf` line: valid section headers, valid and
/// invalid `key : value` / `key = value` forms, comments, continuation
/// lines and outright junk. Every variant is shrinking-friendly.
fn conf_line_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // plausible `key : value` / `key = value` lines
        4 => "[ \t]*[A-Za-z_][A-Za-z0-9_]{0,8}[ \t]*[:=][ \t]*[^\n]{0,15}",
        // section headers: valid forms plus the malformed ones
        2 => prop::sample::select(vec![
            "[default]", "[global]", "[grp:admins]", "[user1]", "[DEFAULT]",
            "[grp:", "[]", "[x] y", "  [indented]", "[dup]",
        ])
            .prop_map(|s| s.to_string()),
        // comments, blanks, continuation lines, keyless junk
        2 => prop::sample::select(vec![
            "# comment", "; comment", "", "   ", "\tindented continuation",
            "no-colon line", "key", ": value", "= value", "  [default]",
        ])
            .prop_map(|s| s.to_string()),
        // random printable junk (never valid syntax by luck alone: the
        // property must hold regardless)
        2 => "[\\u{20}-\\u{7e}\\t]{0,20}",
    ]
}

/// A whole generated config document: 0..=12 lines, newline-joined.
fn conf_doc_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(conf_line_strategy(), 0..=12).prop_map(|lines| {
        let mut doc = lines.join("\n");
        if !doc.is_empty() {
            doc.push('\n');
        }
        doc
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// G2: config parse is total over generated valid/invalid documents —
    /// never panics; either Err-with-message or Ok-with-RawConfig, and
    /// every Ok honours the parse-level invariants: keys lowercased
    /// (upstream `optionxform = str.lower`), distinct section names.
    #[test]
    fn config_parse_is_total_never_panics(doc in conf_doc_strategy()) {
        match parse::parse_config("gen.conf", &doc) {
            Ok(config) => {
                // Section names are distinct (a strict single-source parse
                // rejects duplicate sections, so Ok implies distinct).
                let mut names: Vec<&str> = config.sections().iter().map(|s| s.name()).collect();
                let before = names.len();
                names.sort_unstable();
                names.dedup();
                prop_assert_eq!(names.len(), before, "section names must be distinct");

                // Keys are lowercased, in both the DEFAULT bucket and sections.
                for item in config.defaults() {
                    prop_assert_eq!(item.key(), &item.key().to_lowercase());
                }
                for section in config.sections() {
                    for item in section.items() {
                        prop_assert_eq!(item.key(), &item.key().to_lowercase());
                    }
                }
            }
            Err(e) => {
                // A clean error always carries a non-empty message and
                // renders through Display without panicking.
                prop_assert!(!e.message().is_empty(), "Err must carry a message");
                let rendered = e.to_string();
                prop_assert!(!rendered.is_empty());
            }
        }
    }

    /// G2: `parse_sources` over exactly one source is identical to
    /// `parse_config` of that source (same Ok payload or same error).
    #[test]
    fn parse_sources_single_matches_parse_config(doc in conf_doc_strategy()) {
        let single = parse::parse_config("only.conf", &doc);
        let many = parse::parse_sources(&[("only.conf", &doc)]);
        match (single, many) {
            (Ok(a), Ok(b)) => prop_assert_eq!(a, b),
            (Err(a), Err(b)) => {
                prop_assert_eq!(a.message(), b.message());
                prop_assert_eq!(a.kind(), b.kind());
            }
            _ => panic!("single-source parse_sources must agree with parse_config"),
        }
    }
}

/// Deterministic pin for the config totality property: a document with
/// everything bad in it fails cleanly with the upstream-matching error
/// kinds, and a valid document round-trips keys/sections.
#[test]
fn config_parse_pins_valid_and_invalid() {
    // Valid: keys lowercased, sections distinct, DEFAULT bucket works.
    let doc = "[DEFAULT]\nPath : /bin\n[grp:admins]\nPATH : /usr/bin\n";
    let config = parse::parse_config("pin.conf", doc).expect("valid doc must parse");
    let defaults: Vec<(String, String)> = config
        .defaults()
        .iter()
        .map(|it| (it.key().to_string(), it.value()))
        .collect();
    assert_eq!(defaults, vec![("path".to_string(), "/bin".to_string())]);
    assert_eq!(config.sections().len(), 1);
    assert_eq!(config.sections()[0].name(), "grp:admins");

    // Invalid: no section header at all — clean MissingSectionHeader.
    let err = parse::parse_config("pin.conf", "no_header = 1\n").expect_err("must fail");
    assert_eq!(err.kind(), parse::ParseErrorKind::MissingSectionHeader);
    assert!(!err.message().is_empty());

    // Invalid: duplicate section within one source — clean DuplicateSection.
    let doc = "[default]\na : 1\n[default]\nb : 2\n";
    let err = parse::parse_config("pin.conf", doc).expect_err("must fail");
    assert_eq!(err.kind(), parse::ParseErrorKind::DuplicateSection);
}