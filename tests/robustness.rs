//! D4 — robustness suite: hostile input must never panic.
//!
//! Feeds malformed / truncated / oversized config files, huge command
//! lines, weird paths and unicode/binary garbage through the real entry
//! points — `config::parse::parse_config` / `parse_sources`,
//! `config::resolve::resolve`, `parser::parse` and the authorizer's pure
//! verdict surfaces (`verdict`, `verdict_with_strict`, `is_path_allowed`,
//! `path_violation`, `verdict_with_paths`, `apply_warning`).
//!
//! Acceptance (card D4): zero panics; every hostile input produces a
//! clean error (with a non-empty, upstream-matching message) or a verdict.
//! Specific pins come from the upstream 0.11.1 exception texts recorded in
//! `config::parse` / `config::resolve` (configparser errors,
//! `'x' must be a list`, `Missing parameter ...`); everything else is
//! asserted as "clean": no panic, and an `Err` that always carries a
//! message.
//!
//! Run: cargo test --test robustness

use std::path::PathBuf;

use lshell_rs::authorizer::{
    apply_warning, is_path_allowed, path_violation, verdict, verdict_with_paths, PathFs, Reason,
    Warning,
};
use lshell_rs::config::parse::{parse_config, parse_sources, ParseErrorKind};
use lshell_rs::config::resolve::{resolve, Policy, ResolveContext, ResolveError, Resolved};
use lshell_rs::parser::{parse, CommandAst, ParseError};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse `text` as a config source and require a CLEAN error: `Err` with a
/// non-empty message (upstream-matching text is asserted per-case below).
fn expect_config_err(text: &str) -> lshell_rs::config::parse::ParseError {
    match parse_config("<lshell.conf>", text) {
        Ok(_) => panic!("hostile config must not parse, got Ok for {text:?}"),
        Err(e) => {
            assert!(
                !e.message().is_empty(),
                "parse error must carry a message for {text:?}"
            );
            e
        }
    }
}

/// Resolve one inline config as `alice` with no groups, empty PATH.
fn resolve_text(text: &str) -> Result<Resolved, ResolveError> {
    let raw = parse_config("<lshell.conf>", text).expect("fixture config must parse");
    let ctx = ResolveContext {
        username: "alice",
        groups: &[],
        path_env: Some(""),
    };
    resolve(&raw, &ctx)
}

/// Parse or nothing: the parser must return a `Result` (never panic);
/// callers assert the specific shape they need.
fn parse_or_err(line: &str) -> Result<CommandAst, ParseError> {
    parse(line)
}

/// A policy close to upstream's test.conf: allowed ls/echo/cat, the
/// upstream forbidden set, no deny list (upstream 0.11.1 has none).
fn hostile_policy() -> Policy {
    Policy {
        allowed: ["ls", "echo", "cat"].iter().map(|s| s.to_string()).collect(),
        forbidden: [";", "&", "|", ">", "<", "$(", "${"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        ..Policy::default()
    }
}

/// Verdict invariants: an allow carries no message/reason/warning; a deny
/// carries all three and the message uses the upstream `lshell: ` prefix.
fn assert_verdict_clean(v: &lshell_rs::authorizer::Verdict) {
    if v.allow {
        assert!(v.message.is_none(), "allowed verdict has a message");
        assert!(v.reason.is_none(), "allowed verdict has a reason");
        assert!(v.warning.is_none(), "allowed verdict has a warning");
    } else {
        let message = v.message.as_deref().expect("denied verdict carries a message");
        assert!(
            message.starts_with("lshell: "),
            "denied message must carry the upstream prefix, got {message:?}"
        );
        assert!(v.reason.is_some(), "denied verdict carries a reason");
        assert!(v.warning.is_some(), "denied verdict carries a warning");
    }
}

// ---------------------------------------------------------------------------
// 1. Malformed config files -> clean parse errors, never a panic.
// ---------------------------------------------------------------------------

#[test]
fn config_without_section_header_is_a_clean_error() {
    let e = expect_config_err("allowed : ls\ntimeout : 30\n");
    assert_eq!(e.kind(), ParseErrorKind::MissingSectionHeader);
    assert!(e.message().contains("File contains no section headers."));
}

#[test]
fn truncated_section_header_is_a_clean_error() {
    // "[default" never terminates a header: the line is not a section
    // header, so the file has no section headers yet.
    let e = expect_config_err("[default\nallowed : ls\n");
    assert_eq!(e.kind(), ParseErrorKind::MissingSectionHeader);
}

#[test]
fn duplicate_section_is_a_clean_error() {
    let e = expect_config_err("[default]\nallowed : ls\n\n[default]\nallowed : cat\n");
    assert_eq!(e.kind(), ParseErrorKind::DuplicateSection);
}

#[test]
fn duplicate_option_is_a_clean_error() {
    let e = expect_config_err("[default]\nallowed : ls\nallowed : cat\n");
    assert_eq!(e.kind(), ParseErrorKind::DuplicateOption);
}

#[test]
fn orphan_option_line_is_a_clean_parsing_error() {
    // Upstream testfile shape: a bare line before any section header.
    let e = expect_config_err("[global]\nallowed : ls\nbadline here\n");
    assert_eq!(e.kind(), ParseErrorKind::Parsing);
    assert!(e.message().contains("Source contains parsing errors:"));
}

#[test]
fn garbage_configs_never_panic_and_error_cleanly() {
    // Each of these must yield a clean result: either Ok (the stdlib
    // parser tolerates it) or Err with a message. A panic is a failure.
    let hostile: &[&str] = &[
        "",                        // empty file
        "\n\n\n",                  // blank lines only
        "]]]bogus\n",              // stray closers
        "[[double]]\nallowed:ls\n", // double-bracket header
        "[grp:\nallowed : ls\n",  // unterminated group section
        "[default]\n = orphan\n", // value without key
        "[default]\nkey\n",       // key without value
        "[default]\nallowed : ls\x00NUL\n",       // NUL byte
        "[default]\nallowed : ls\x01\x02 ctrl\n", // control chars
        "[default]\nallowed : ☃ snowman\n",       // unicode value
        "[default]\nallowed : 你好世界\n",         // CJK value
        "[default]\r\nallowed : ls\r\n",          // CRLF endings
        "[default]\nallowed : ['ls', 'ca",        // truncated (no newline)
        "[default]\nallowed : ['ls',\n",          // unterminated list
        "[default]\n\n\n\n\n",                    // trailing blanks only
    ];
    for text in hostile {
        match parse_config("<lshell.conf>", text) {
            Ok(_) => {}
            Err(e) => assert!(
                !e.message().is_empty(),
                "parse error must carry a message for {text:?}"
            ),
        }
    }
}

#[test]
fn binary_garbage_config_is_clean() {
    // Lossless "binary" garbage as valid UTF-8: replacement chars,
    // combining marks, lone surrogates are impossible in Rust `str`, so
    // the boundary itself rejects them — everything here must still be a
    // clean Ok/Err.
    let junk: String = (0..500u32)
        .map(|i| char::from_u32(0x20 + (i * 7919) % 0x1000).unwrap())
        .collect();
    let text = format!("[default]\nallowed : {junk}\n");
    match parse_config("<lshell.conf>", &text) {
        Ok(_) => {}
        Err(e) => assert!(!e.message().is_empty()),
    }
}

#[test]
fn parse_sources_propagates_a_malformed_later_source_cleanly() {
    let good = "[default]\nallowed : ls\n";
    let bad = "no header here\n";
    let err = parse_sources(&[("<a>", good), ("<b>", bad)]).expect_err("must be a clean error");
    assert!(!err.message().is_empty());
}

// ---------------------------------------------------------------------------
// 2. Oversized config files -> clean result, never a panic or unbounded
//    hang (bounded by the test harness timeout).
// ---------------------------------------------------------------------------

#[test]
fn oversized_single_line_config_is_a_clean_error() {
    // A 1 MB option-less line: the stdlib parser rejects it, the port
    // must report it with a message (never panic on the length).
    let line = "x".repeat(1_000_000);
    let text = format!("[default]\n{line}\n");
    let e = expect_config_err(&text);
    assert_eq!(e.kind(), ParseErrorKind::Parsing);
}

#[test]
fn oversized_multi_key_config_parses_cleanly() {
    // 50k distinct keys: the parser must handle the volume and keep all
    // items (no silent truncation, no panic).
    let mut text = String::from("[default]\n");
    for i in 0..50_000 {
        text.push_str(&format!("key{i} : value{i}\n"));
    }
    let raw = parse_config("<lshell.conf>", &text).expect("large config must parse");
    let section = raw.get_section("default").expect("section present");
    assert_eq!(section.items().len(), 50_000);
}

#[test]
fn oversized_list_value_is_clean() {
    // A 10k-element list literal: parse-level acceptance only (value
    // schema belongs to resolve).
    let items = (0..10_000)
        .map(|i| format!("'cmd{i}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let text = format!("[default]\nallowed : [{items}]\n");
    match parse_config("<lshell.conf>", &text) {
        Ok(_) => {}
        Err(e) => assert!(!e.message().is_empty()),
    }
}

// ---------------------------------------------------------------------------
// 3. Malformed VALUES -> clean resolve errors with upstream messages.
// ---------------------------------------------------------------------------

#[test]
fn missing_required_parameters_is_a_clean_resolve_error() {
    let e = resolve_text("[default]\nallowed : ['ls']\n").expect_err("must fail cleanly");
    assert!(
        e.message().contains("Missing parameter 'forbidden'"),
        "got {:?}",
        e.message()
    );
}

#[test]
fn non_list_allowed_is_a_clean_resolve_error() {
    // Pinned by config::resolve unit tests (upstream test_61): a scalar
    // value fails the list schema with the upstream message.
    let e = resolve_text("[default]\nallowed : 1\nforbidden : [';']\nwarning_counter : 2\n")
        .expect_err("must fail cleanly");
    assert_eq!(e.message(), "'allowed' must be a list");
    // A bare word is rejected at the value-literal boundary instead —
    // also a clean error with a message.
    let e = resolve_text("[default]\nallowed : ls\nforbidden : []\nwarning_counter : 2\n")
        .expect_err("must fail cleanly");
    assert!(e.message().contains("Invalid value for 'allowed'"));
}

#[test]
fn non_list_path_is_a_clean_resolve_error() {
    let e = resolve_text(
        "[default]\nallowed : ['ls']\nforbidden : []\nwarning_counter : 2\npath : 5\n",
    )
    .expect_err("must fail cleanly");
    assert_eq!(e.message(), "'path' must be a list");
}

#[test]
fn malformed_list_values_never_panic_resolve() {
    let hostile: &[&str] = &[
        "[default]\nallowed : ['ls'\n", // unterminated literal
        "[default]\nallowed : [,]\n",   // empty element
        "[default]\nallowed : ['a' 'b']\n", // two literals, no comma
        "[default]\nallowed : (ls)\n",  // tuple, not a list
        "[default]\nforbidden : 'a string'\n",
        "[default]\nwarning_counter : not-an-int\n",
        "[default]\nwarning_counter : 2.5\n",
    ];
    for text in hostile {
        // Parse may or may not accept; resolve must never panic and any
        // Err must carry a message.
        if let Ok(raw) = parse_config("<lshell.conf>", text) {
            let ctx = ResolveContext {
                username: "alice",
                groups: &[],
                path_env: Some(""),
            };
            if let Err(e) = resolve(&raw, &ctx) {
                assert!(!e.message().is_empty(), "resolve error needs a message: {text:?}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Huge / hostile command lines -> clean parse verdicts.
// ---------------------------------------------------------------------------

#[test]
fn empty_and_whitespace_lines_are_clean_empty_errors() {
    for line in ["", " ", "\t", "\n", "  \t\r "] {
        assert_eq!(parse_or_err(line), Err(ParseError::Empty), "for {line:?}");
    }
}

#[test]
fn huge_command_line_is_parsed_and_rejected_by_validate() {
    // A 1 MB single word: parse must cope (no panic), and the upstream
    // `validate_command` surface must reject the >255-char token.
    let line = "a".repeat(1_000_000);
    let ast = parse_or_err(&line).expect("one huge word is valid syntax");
    assert!(!ast.validate(), "255-char cap must reject the huge token");
}

#[test]
fn huge_token_count_is_rejected_by_validate() {
    // 50k arguments: syntax-valid, but validate_command's 20-token cap
    // must reject it.
    let line = "ls ".repeat(50_000) + "&& true";
    let ast = parse_or_err(line.trim_end()).expect("valid syntax");
    assert!(!ast.validate(), "20-token cap must reject the huge line");
}

#[test]
fn control_characters_are_stripped_then_cleaned() {
    // Upstream `_clean_input`: NUL and control chars are stripped, so
    // "\0ls" parses as `ls` — a clean verdict, not a panic.
    let ast = parse_or_err("\u{0}ls").expect("NUL stripped, `ls` parses");
    assert_eq!(ast.segments[0].command.name(), Some("ls"));
    // Control-only lines clean to empty -> the Empty error.
    assert_eq!(parse_or_err("\u{01}\u{02}\u{1f}"), Err(ParseError::Empty));
}

#[test]
fn unicode_and_del_garbage_is_a_clean_unknown_syntax_error() {
    let hostile = [
        "echo naïve",
        "echo 你好",
        "echo ☃",
        "ls\u{7f}",      // DEL is outside the ASCII printables
        "echo \u{200b}", // zero-width space
    ];
    for line in hostile {
        assert_eq!(
            parse_or_err(line),
            Err(ParseError::UnknownSyntax),
            "for {line:?}"
        );
    }
}

#[test]
fn operator_soup_never_panics() {
    // Every one of these must be a clean Ok/Err; several are pinned.
    assert_eq!(parse_or_err("&& ls"), Err(ParseError::UnknownSyntax));
    assert_eq!(parse_or_err("ls &&&&&& cat"), Err(ParseError::UnknownSyntax));
    assert_eq!(parse_or_err("ls ||"), Err(ParseError::UnknownSyntax));
    assert_eq!(parse_or_err("| ls"), Err(ParseError::UnknownSyntax));
    for line in [
        "echo 'unterminated",
        "echo \"unterminated",
        "echo `unterminated",
        "echo $(unterminated",
        "echo ${unterminated",
        "echo \\",
        "a > > b",
        "a > b > c",
        "ls > a b",
        "ls & echo",
        "echo & & ls",
        "a & b",
        ";;;",
        "a ; ; b",
        "echo hi >/tmp/out 2>&1",
        "2> f",
    ] {
        if let Ok(ast) = parse_or_err(line) {
            // If it parses, the AST must be structurally usable.
            assert!(!ast.segments.is_empty(), "parsed line has no segments: {line:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Hostile lines through the authorizer -> clean verdicts.
// ---------------------------------------------------------------------------

#[test]
fn authorizer_verdicts_are_clean_for_hostile_lines() {
    let policy = hostile_policy();
    let lines = [
        "cat /etc/shadow",
        "rm -rf /",
        "echo $(whoami)",
        "echo ${HOME}",
        "echo `id`",
        "ls; rm -rf /",
        "ls | cat",
        "cat /etc/passwd > /tmp/x",
        "sudo su",
        "ls && cat /etc/shadow",
        "cat /etc/../../etc/shadow",
        "echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ];
    for line in lines {
        let ast = parse(line).unwrap_or_else(|e| panic!("fixture line must parse: {line:?}: {e}"));
        assert_verdict_clean(&verdict(&ast, &policy));
    }
}

#[test]
fn authorizer_pins_upstream_denial_semantics() {
    let policy = hostile_policy();
    // `;` is on the forbidden list -> counted forbidden-character hit.
    let ast = parse("ls; rm -rf /").unwrap();
    let v = verdict(&ast, &policy);
    assert!(!v.allow);
    assert_eq!(
        v.reason,
        Some(Reason::Forbidden {
            item: ";".to_string()
        })
    );
    // A command missing from the allow-list, non-strict mode: a clean
    // deny (list verdicts carry no path ACLs — those are P9's
    // `verdict_with_paths`).
    let ast = parse("rm -rf /").unwrap();
    let v = verdict(&ast, &policy);
    assert!(!v.allow);
    assert_verdict_clean(&v);
}

#[test]
fn warning_counter_application_never_panics() {
    // Counted warnings at the boundary values: decrement, terminate
    // below zero; uncounted never touches the counter.
    for counter in [-100i32, -1, 0, 1, 2, 1000] {
        let counted = apply_warning(
            counter,
            &Warning::Counted("lshell: warning: x".to_string()),
        );
        assert!(!counted.messages.is_empty());
        if counter - 1 < 0 {
            assert!(counted.terminate, "counter {counter} must terminate");
        } else {
            assert_eq!(counted.counter, counter - 1);
            assert!(!counted.terminate);
        }
        let uncounted = apply_warning(
            counter,
            &Warning::Uncounted("lshell: unknown syntax".to_string()),
        );
        assert_eq!(uncounted.counter, counter);
        assert!(!uncounted.terminate);
    }
}

// ---------------------------------------------------------------------------
// 6. Weird paths -> clean ACL verdicts.
// ---------------------------------------------------------------------------

/// Weird path candidates: every shape a hostile user can type.
fn weird_paths() -> Vec<String> {
    vec![
        String::new(),
        "/".to_string(),
        "//".to_string(),
        "///".to_string(),
        "/..".to_string(),
        "/../etc".to_string(),
        "/tmp/../etc/shadow".to_string(),
        "./relative".to_string(),
        "~/home".to_string(),
        "$HOME/x".to_string(),
        "%u/x".to_string(),
        "~user/x".to_string(),
        "/tmp/\u{0}nul".to_string(),
        "/tmp/\u{7f}del".to_string(),
        "/tmp/☃".to_string(),
        "/tmp/".to_string(),
        ("a/".repeat(5_000)).to_string(),
    ]
}

#[test]
fn path_acl_with_empty_lists_is_unrestricted_for_every_weird_path() {
    // Documented legacy semantics: empty allow-list ⇒ unrestricted
    // unless a deny root matches; no roots here ⇒ always allowed.
    for candidate in weird_paths() {
        assert!(
            is_path_allowed(&candidate, &[], &[]),
            "empty ACLs must allow {candidate:?}"
        );
    }
}

#[test]
fn path_acl_specificity_pins() {
    // Pinned by the module docs: ['/' ] - ['/var'] with /usr allowed.
    let allowed = vec![PathBuf::from("/")];
    let denied = vec![PathBuf::from("/var")];
    assert!(!is_path_allowed("/var", &allowed, &denied));
    assert!(!is_path_allowed("/var/log", &allowed, &denied));
    assert!(is_path_allowed("/usr", &allowed, &denied));
    assert!(is_path_allowed("/", &allowed, &denied));
    for candidate in weird_paths() {
        // Total function: never panics, any bool is acceptable.
        let _ = is_path_allowed(&candidate, &allowed, &denied);
    }
}

#[test]
fn path_verdict_fails_closed_on_empty_expansion() {
    // Upstream fail-closed signal: a malformed token (e.g. NUL) expands
    // to no candidates ⇒ denial on the raw token.
    let policy = hostile_policy();
    // NUL is stripped by `_clean_input`, so this line is `cat /etc/passwd`
    // with a hostile raw form; the fail-closed signal is the empty
    // expansion, which the injected filesystem supplies.
    let ast = parse("cat /etc/\u{0}passwd").expect("NUL stripped; line parses");
    let fs = PathFs {
        expand: &|_token: &str| Vec::new(),
        is_dir: &|_p: &str| false,
    };
    let v = path_violation(&ast, &policy, &fs, None).expect("fail-closed denial");
    assert!(!v.allow);
    assert!(v
        .message
        .as_deref()
        .unwrap()
        .starts_with("lshell: forbidden path: "));
}

#[test]
fn path_verdict_denies_tokens_outside_acl_and_bad_cwd() {
    let mut policy = hostile_policy();
    policy.path.allowed = vec![PathBuf::from("/tmp")];
    let fs = PathFs {
        expand: &|token: &str| vec![token.to_string()],
        is_dir: &|_p: &str| false,
    };

    // Path token outside the ACL.
    let ast = parse("cat /etc/passwd").unwrap();
    let v = verdict_with_paths(&ast, &policy, false, &fs, None);
    assert!(!v.allow);
    assert!(matches!(
        v.reason,
        Some(Reason::PathViolation { cwd_denied: false, .. })
    ));

    // Clean line but a denied current directory: cwd_denied flags the
    // home_path chdir the runner must perform.
    let ast = parse("ls").unwrap();
    let v = verdict_with_paths(&ast, &policy, false, &fs, Some("/home/alice"));
    assert!(!v.allow);
    assert!(matches!(
        v.reason,
        Some(Reason::PathViolation {
            cwd_denied: true,
            ..
        })
    ));
}

#[test]
fn path_tokens_survive_weird_line_shapes() {
    // path_tokens_from_ast is total over every AST the parser produces.
    let lines = [
        "cat /etc/passwd",
        "echo a > /tmp/out",
        "ls &",
        "cat /a && cat /b",
        "echo x; /usr/bin/env",
    ];
    for line in lines {
        let ast = parse(line).unwrap_or_else(|e| panic!("fixture must parse: {line:?}: {e}"));
        let _ = lshell_rs::authorizer::path_tokens_from_ast(&ast);
    }
}

// ---------------------------------------------------------------------------
// 7. Weird paths THROUGH config resolution (path ACL values).
// ---------------------------------------------------------------------------

#[test]
fn weird_path_config_values_resolve_cleanly() {
    let text = "[default]\nallowed : ['ls']\nforbidden : []\nwarning_counter : 2\n\
path : ['/tmp', '/var', '', '/', '~']\n";
    let r = resolve_text(text).expect("weird-but-legal path values must resolve");
    assert!(!r.policy.path.allowed.is_empty());
}