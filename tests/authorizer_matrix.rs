//! T3 — integration tests: authorizer allow/deny verdicts (the SECURITY
//! matrix, G3). Every cell is (lshell.conf fixture × command line): the
//! fixture is the crate's own config format, fed through the ported config
//! parser + resolver (P2 `config::parse` / P5 `config::resolve`) into the
//! effective `Policy`, then the shipped authorizer (P6 core: allow/deny
//! lists, forbidden scan, sudo/privilege-escalation limit; P9: path/
//! home_path ACL, the grep implicit-pattern "regex rule") renders the
//! verdict. Each cell asserts the verdict AND the warning reason (the
//! message, the `Reason` and the `Warning`); any mismatch against the
//! recorded original is a release blocker.
//!
//! Seeded from the pinned upstream 0.11.1 (tag `eb1b1362`) test suite
//! (526 tests): `test/test_unit.py` TestFunctions U03/U04/U05
//! (forbidden single/double pipe, substring), `test/testfiles/test.conf`
//! (allowed/forbidden/warning_counter shape), `lshell/engine/authorizer.py`
//! (`check_secure` order: forbidden scan → segments (deny list → sudo →
//! allow list) → `_first_path_violation`), `lshell/sec.py` (`check_path`,
//! `_path_tokens_from_line`, `_grep_implicit_pattern_index`,
//! `warn_count`/`warn_unknown_syntax`).
//!
//! Matrix scope notes (parity-driven, not gaps):
//! * The command deny list (`Policy::denied`) has no upstream 0.11.1
//!   config source (it stays empty for upstream-derived policies), so it
//!   has no config-fed cell here; the port-side extension is pinned by
//!   the authorizer's own unit tests.
//! * `Policy::regex_rules` is inert by design (no recorded upstream
//!   verdict exists for arbitrary regex rules); the P9 "regex rule" that
//!   HAS recorded upstream behavior is grep's implicit pattern not being
//!   read as a path token — pinned by a cell below.
//!
//! Fixtures: `tests/fixtures/matrix/*.conf` (this card's `files`).
//! Run: cargo test --test authorizer_matrix
//!
//! Phase 5, after P6 and P9 land: the full matrix compiles against the
//! shipped authorizer.

use lshell_rs::authorizer::{
    apply_warning, verdict_with_paths, verdict_with_strict, PathFs, Reason, Verdict, Warning,
};
use lshell_rs::config::parse::parse_config;
use lshell_rs::config::resolve::{resolve, Policy, ResolveContext};
use lshell_rs::parser::{parse, CommandAst};

const ALLOWLIST: &str = include_str!("fixtures/matrix/allowlist.conf");
const SUDO: &str = include_str!("fixtures/matrix/sudo.conf");
const PATHS: &str = include_str!("fixtures/matrix/paths.conf");
const PRECEDENCE: &str = include_str!("fixtures/matrix/precedence.conf");

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse one matrix fixture and resolve it through the ported config
/// pipeline (P2 + P5) into the effective policy the authorizer consumes.
fn policy_from(text: &str, username: &str, groups: &[&str]) -> Policy {
    let raw = parse_config("<lshell.conf>", text).expect("matrix fixture must parse");
    let ctx = ResolveContext {
        username,
        groups,
        path_env: Some(""),
    };
    resolve(&raw, &ctx)
        .expect("matrix fixture must resolve")
        .policy
}

/// Parse or panic: every matrix line is upstream-green syntax.
fn ast(line: &str) -> CommandAst {
    parse(line).unwrap_or_else(|e| panic!("matrix line must parse: {line:?}: {e}"))
}

/// The counted-warning shape with the given primary message.
fn counted(msg: &str) -> Warning {
    Warning::Counted(msg.to_string())
}

/// One ALLOWED matrix cell: allow with no message/reason/warning.
fn expect_allowed(v: &Verdict) {
    assert!(v.allow, "expected allow, got {v:?}");
    assert_eq!(v.message, None, "allowed cell carries no message");
    assert_eq!(v.reason, None, "allowed cell carries no reason");
    assert_eq!(v.warning, None, "allowed cell carries no warning");
}

/// One DENIED matrix cell: verdict AND warning reason, all three parts.
fn expect_denied(v: &Verdict, message: &str, reason: &Reason, warning: &Warning) {
    assert!(!v.allow, "expected denial, got allow");
    assert_eq!(
        v.message.as_deref(),
        Some(message),
        "denied cell message mismatch"
    );
    assert_eq!(
        v.reason.as_ref(),
        Some(reason),
        "denied cell reason mismatch"
    );
    assert_eq!(
        v.warning.as_ref(),
        Some(warning),
        "denied cell warning mismatch"
    );
}

/// Path-ACL verdict with a deterministic fake filesystem: absolute tokens
/// expand to themselves, no directory ever carries the message trailing
/// slash (upstream `os.path.isdir` probe stubbed out — the cell only
/// depends on the ACL, not the host FS).
fn path_verdict(line: &str, p: &Policy, cwd: Option<&str>) -> Verdict {
    let expand = |token: &str| -> Vec<String> {
        if token.starts_with('/') {
            vec![token.to_string()]
        } else {
            vec![]
        }
    };
    let is_dir = |_d: &str| -> bool { false };
    let fs = PathFs {
        expand: &expand,
        is_dir: &is_dir,
    };
    verdict_with_paths(&ast(line), p, false, &fs, cwd)
}

/// The pinned home directory every fixture resolves to (never the host
/// $HOME — the matrix must be deterministic on any host).
const HOME: &str = "/home/alice";

// ---------------------------------------------------------------------------
// Fixture sanity: the resolved policy is exactly the matrix's config.
// ---------------------------------------------------------------------------

#[test]
fn fixtures_resolve_to_the_expected_effective_policy() {
    let p = policy_from(ALLOWLIST, "alice", &[]);
    assert_eq!(p.allowed, vec!["ls", "echo", "cat"]);
    assert_eq!(p.forbidden, vec![";", "|"]);
    assert!(p.sudo_commands.is_empty());
    assert_eq!(p.path.home_path, std::path::Path::new(HOME));

    let p = policy_from(SUDO, "alice", &[]);
    assert_eq!(p.allowed, vec!["sudo", "ls"]);
    assert_eq!(p.sudo_commands, vec!["apt-get", "ls"]);

    let p = policy_from(PATHS, "alice", &[]);
    assert_eq!(p.allowed, vec!["ls", "cat", "grep"]);
    assert_eq!(p.forbidden, vec!["rm"]);
    // allow half = /etc + home_path appended by resolve (upstream
    // get_config_user), deny half = /etc/secret.
    assert_eq!(p.path.allowed.len(), 2);
    assert!(p.path.allowed.contains(&"/etc".into()));
    assert!(p.path.allowed.contains(&HOME.into()));
    assert_eq!(p.path.denied, vec![std::path::PathBuf::from("/etc/secret")]);

    let p = policy_from(PRECEDENCE, "alice", &["ops"]);
    assert_eq!(p.allowed, vec!["ls", "cat", "echo"]);
    assert_eq!(p.forbidden, vec![";", "|"]);
}

// ---------------------------------------------------------------------------
// allowlist.conf — allow list, unknown-syntax miss, strict mode, forbidden
// scan precedence, warning-counter interactions (P6 cells).
// ---------------------------------------------------------------------------

#[test]
fn allowlist_permits_listed_commands() {
    let p = policy_from(ALLOWLIST, "alice", &[]);
    // Bare name hit.
    expect_allowed(&verdict_with_strict(&ast("ls"), &p, false));
    // Full-line miss but bare-name hit (upstream order: line first, name
    // second — either hit allows).
    expect_allowed(&verdict_with_strict(&ast("ls -l /tmp"), &p, false));
    expect_allowed(&verdict_with_strict(&ast("echo hi"), &p, false));
    expect_allowed(&verdict_with_strict(&ast("cat notes.txt"), &p, false));
}

#[test]
fn allowlist_miss_denies_as_unknown_syntax_uncounted() {
    let p = policy_from(ALLOWLIST, "alice", &[]);
    // Upstream non-strict (`strict` defaults to 0): the miss is
    // `warn_unknown_syntax` — message on stderr, counter untouched.
    expect_denied(
        &verdict_with_strict(&ast("rm file"), &p, false),
        "lshell: unknown syntax: rm file",
        &Reason::CommandNotAllowed {
            command: "rm".into(),
            full_command: "rm file".into(),
        },
        &Warning::Uncounted("lshell: unknown syntax: rm file".to_string()),
    );
    expect_denied(
        &verdict_with_strict(&ast("rm -rf /"), &p, false),
        "lshell: unknown syntax: rm -rf /",
        &Reason::CommandNotAllowed {
            command: "rm".into(),
            full_command: "rm -rf /".into(),
        },
        &Warning::Uncounted("lshell: unknown syntax: rm -rf /".to_string()),
    );
}

#[test]
fn strict_mode_counts_the_allowlist_miss() {
    let p = policy_from(ALLOWLIST, "alice", &[]);
    // Upstream strict=1: the same miss is a forbidden command, counted.
    expect_denied(
        &verdict_with_strict(&ast("rm file"), &p, true),
        "lshell: forbidden command: \"rm\"",
        &Reason::CommandNotAllowed {
            command: "rm".into(),
            full_command: "rm file".into(),
        },
        &counted("lshell: forbidden command: \"rm\""),
    );
}

#[test]
fn forbidden_scan_beats_allowlist_and_everything_else() {
    let p = policy_from(ALLOWLIST, "alice", &[]);
    // The forbidden scan runs over the whole line BEFORE segments (and
    // before any path check): even a line whose command is allowed is
    // denied on the character.
    expect_denied(
        &verdict_with_strict(&ast("ls; rm -rf /"), &p, false),
        "lshell: forbidden character: \";\"",
        &Reason::Forbidden { item: ";".into() },
        &counted("lshell: forbidden character: \";\""),
    );
    // Single pipe is forbidden (upstream U04); the double-pipe escape
    // (U03) is covered by the authorizer's unit tests.
    expect_denied(
        &verdict_with_strict(&ast("ls | cat"), &p, false),
        "lshell: forbidden character: \"|\"",
        &Reason::Forbidden { item: "|".into() },
        &counted("lshell: forbidden character: \"|\""),
    );
}

#[test]
fn warning_counter_interaction_matches_upstream_warn_count() {
    // The fixture pins warning_counter = 2; a Counted denial decrements
    // first and terminates below zero (sec.warn_count); the Uncounted
    // miss never touches it (sec.warn_unknown_syntax).
    let p = policy_from(ALLOWLIST, "alice", &[]);
    let v = verdict_with_strict(&ast("ls | cat"), &p, false);
    let warning = v.warning.clone().expect("denied cell carries a warning");

    let eff = apply_warning(2, &warning);
    assert_eq!(eff.counter, 1);
    assert!(!eff.terminate);
    assert_eq!(
        eff.messages,
        vec![
            "lshell: forbidden character: \"|\"".to_string(),
            "lshell: warning: 1 violation remaining before session termination".to_string(),
        ]
    );

    let eff = apply_warning(1, &warning);
    assert_eq!(eff.counter, 0);
    assert!(!eff.terminate);
    assert_eq!(eff.messages[1], "lshell: warning: 0 violations remaining before session termination");

    let eff = apply_warning(0, &warning);
    assert_eq!(eff.counter, -1);
    assert!(eff.terminate);
    assert_eq!(
        eff.messages[1],
        "lshell: session terminated: warning limit exceeded"
    );

    // The uncounted miss: counter untouched, no termination line.
    let v = verdict_with_strict(&ast("rm file"), &p, false);
    let eff = apply_warning(2, v.warning.as_ref().expect("miss carries a warning"));
    assert_eq!(eff.counter, 2);
    assert!(!eff.terminate);
    assert_eq!(eff.messages.len(), 1);
}

// ---------------------------------------------------------------------------
// sudo.conf — privilege-escalation limit (P6 sudo cells).
// ---------------------------------------------------------------------------

#[test]
fn sudo_subcommand_outside_sudo_commands_is_denied() {
    let p = policy_from(SUDO, "alice", &[]);
    // Listed subcommand passes the escalation limit; the allow-list hit
    // is the bare `sudo` name (upstream order).
    expect_allowed(&verdict_with_strict(&ast("sudo apt-get update"), &p, false));
    expect_allowed(&verdict_with_strict(&ast("sudo"), &p, false));
    // Unlisted subcommand: forbidden sudo command, counted, message
    // carries the reconstructed line.
    expect_denied(
        &verdict_with_strict(&ast("sudo rm x"), &p, false),
        "lshell: forbidden sudo command: \"sudo rm x\"",
        &Reason::SudoCommand {
            line: "sudo rm x".into(),
            sudocmd: Some("rm".into()),
        },
        &counted("lshell: forbidden sudo command: \"sudo rm x\""),
    );
}

#[test]
fn sudo_without_a_command_fails_closed() {
    let p = policy_from(SUDO, "alice", &[]);
    // `sudo -u root` with no command at all: upstream warns on the whole
    // line with no sudocmd payload — never allowed.
    expect_denied(
        &verdict_with_strict(&ast("sudo -u root"), &p, false),
        "lshell: forbidden sudo command: \"sudo -u root\"",
        &Reason::SudoCommand {
            line: "sudo -u root".into(),
            sudocmd: None,
        },
        &counted("lshell: forbidden sudo command: \"sudo -u root\""),
    );
    // `sudo -u user ls`: the escalation limit sees `ls` (listed).
    expect_allowed(&verdict_with_strict(&ast("sudo -u root ls"), &p, false));
}

// ---------------------------------------------------------------------------
// paths.conf — path/home_path ACL and precedence interactions (P9 cells).
// ---------------------------------------------------------------------------

#[test]
fn paths_inside_the_acl_are_allowed() {
    let p = policy_from(PATHS, "alice", &[]);
    // /etc (allow half) and /home/alice (home_path appended by resolve).
    expect_allowed(&path_verdict("ls /etc/passwd", &p, Some(HOME)));
    expect_allowed(&path_verdict("cat /home/alice/notes.txt", &p, Some(HOME)));
    expect_allowed(&path_verdict("ls /etc", &p, Some(HOME)));
}

#[test]
fn paths_outside_or_denied_by_the_acl_are_counted() {
    let p = policy_from(PATHS, "alice", &[]);
    // Deny half: /etc/secret and everything under it.
    expect_denied(
        &path_verdict("ls /etc/secret/keys", &p, Some(HOME)),
        "lshell: forbidden path: \"/etc/secret/keys\"",
        &Reason::PathViolation {
            path: "/etc/secret/keys".into(),
            cwd_denied: false,
        },
        &counted("lshell: forbidden path: \"/etc/secret/keys\""),
    );
    // Miss on the allow half: no allow root matches "/" → denied.
    expect_denied(
        &path_verdict("ls /", &p, Some(HOME)),
        "lshell: forbidden path: \"/\"",
        &Reason::PathViolation {
            path: "/".into(),
            cwd_denied: false,
        },
        &counted("lshell: forbidden path: \"/\""),
    );
}

#[test]
fn denied_current_directory_is_flagged_for_the_home_path_rule() {
    let p = policy_from(PATHS, "alice", &[]);
    // Cwd "/" misses the ACL: the verdict denies AND flags cwd_denied so
    // the runner reproduces upstream's chdir-to-home_path + prompt refresh.
    expect_denied(
        &path_verdict("ls", &p, Some("/")),
        "lshell: forbidden path: \"/\"",
        &Reason::PathViolation {
            path: "/".into(),
            cwd_denied: true,
        },
        &counted("lshell: forbidden path: \"/\""),
    );
}

#[test]
fn precedence_interactions_of_the_verdict_phases() {
    let p = policy_from(PATHS, "alice", &[]);
    // 1. The forbidden scan runs FIRST: "rm /etc/secret" denies on the
    //    forbidden entry, not on the path.
    expect_denied(
        &path_verdict("rm /etc/secret", &p, Some(HOME)),
        "lshell: forbidden character: \"rm\"",
        &Reason::Forbidden { item: "rm".into() },
        &counted("lshell: forbidden character: \"rm\""),
    );
    // 2. An allow-list miss returns BEFORE the path scan (upstream
    //    check_secure order): "w" is neither allowed nor forbidden.
    expect_denied(
        &path_verdict("w /etc/secret", &p, Some(HOME)),
        "lshell: unknown syntax: w /etc/secret",
        &Reason::CommandNotAllowed {
            command: "w".into(),
            full_command: "w /etc/secret".into(),
        },
        &Warning::Uncounted("lshell: unknown syntax: w /etc/secret".to_string()),
    );
    // 3. The P9 "regex rule": grep's implicit PATTERN is never read as a
    //    path token; only the real operand ("/etc/secret") denies.
    expect_denied(
        &path_verdict("grep secret /etc/secret", &p, Some(HOME)),
        "lshell: forbidden path: \"/etc/secret\"",
        &Reason::PathViolation {
            path: "/etc/secret".into(),
            cwd_denied: false,
        },
        &counted("lshell: forbidden path: \"/etc/secret\""),
    );
}

// ---------------------------------------------------------------------------
// precedence.conf — section precedence feeding the verdict (P5 × P6 cells).
// ---------------------------------------------------------------------------

#[test]
fn resolved_sections_drive_the_verdicts() {
    // alice (member of ops): default + [grp:ops] + [alice] all apply —
    // user > group > default, +/- edits merge.
    let p = policy_from(PRECEDENCE, "alice", &["ops"]);
    expect_allowed(&verdict_with_strict(&ast("ls"), &p, false));
    expect_allowed(&verdict_with_strict(&ast("cat x"), &p, false));
    expect_allowed(&verdict_with_strict(&ast("echo hi"), &p, false));
    // Default-only forbid still bites; the group's | edit joins it.
    expect_denied(
        &verdict_with_strict(&ast("echo a; b"), &p, false),
        "lshell: forbidden character: \";\"",
        &Reason::Forbidden { item: ";".into() },
        &counted("lshell: forbidden character: \";\""),
    );
    expect_denied(
        &verdict_with_strict(&ast("ls | cat"), &p, false),
        "lshell: forbidden character: \"|\"",
        &Reason::Forbidden { item: "|".into() },
        &counted("lshell: forbidden character: \"|\""),
    );
    expect_denied(
        &verdict_with_strict(&ast("rm x"), &p, false),
        "lshell: unknown syntax: rm x",
        &Reason::CommandNotAllowed {
            command: "rm".into(),
            full_command: "rm x".into(),
        },
        &Warning::Uncounted("lshell: unknown syntax: rm x".to_string()),
    );
}

#[test]
fn user_without_sections_gets_only_the_default_policy() {
    // bob: no [grp] membership, no [bob] section — the default list
    // alone drives the verdicts (group/user edits must NOT leak).
    let p = policy_from(PRECEDENCE, "bob", &[]);
    expect_allowed(&verdict_with_strict(&ast("ls"), &p, false));
    expect_denied(
        &verdict_with_strict(&ast("cat x"), &p, false),
        "lshell: unknown syntax: cat x",
        &Reason::CommandNotAllowed {
            command: "cat".into(),
            full_command: "cat x".into(),
        },
        &Warning::Uncounted("lshell: unknown syntax: cat x".to_string()),
    );
    expect_denied(
        &verdict_with_strict(&ast("echo hi"), &p, false),
        "lshell: unknown syntax: echo hi",
        &Reason::CommandNotAllowed {
            command: "echo".into(),
            full_command: "echo hi".into(),
        },
        &Warning::Uncounted("lshell: unknown syntax: echo hi".to_string()),
    );
    // The default-only forbidden ';' still denies.
    expect_denied(
        &verdict_with_strict(&ast("ls; rm"), &p, false),
        "lshell: forbidden character: \";\"",
        &Reason::Forbidden { item: ";".into() },
        &counted("lshell: forbidden character: \";\""),
    );
}