//! Security core (P6): allow/deny lists, forbidden entries, and the
//! privilege-escalation (`sudo_commands`) limit, as a pure verdict over a
//! parsed command line.
//!
//! Port source: lshell 0.11.1 `lshell/sec.py::check_secure` (pinned tag
//! `eb1b1362`) plus the message templates in `lshell/messages.py`. The
//! verdict is a pure function of (AST, Policy): no I/O, no counter
//! mutation — the counter *effect* is reported as data ([`Warning`],
//! [`apply_warning`]) so the phase-4 session runner can replay upstream
//! `warn_count` semantics exactly.
//!
//! # Upstream decision order (check_secure), and what P6 covers
//!
//! 1. quoted-path extraction (`check_path`) — **out of scope**, lands with
//!    P9 (path/regex rules, phase 4);
//! 2. control-character scan of the raw line — **out of scope**: the P3
//!    parser strips control characters in `clean_input` and rejects the
//!    remaining non-printables, so an AST cannot observe them; the phase-4
//!    executor re-checks the raw line (upstream `test_check_secure_rejects_
//!    control_char_in_line` is recorded as a parity gap here);
//! 3. the `forbidden` list scan over the whole line — **in scope** (below);
//! 4. `$(...)` / backquote / `${...}` recursion — **out of scope** (phase 4;
//!    forbidden entries like `"$("` are still caught by the list scan);
//! 5. per-segment sudo check, then the allow-list check — **in scope**.
//!
//! # Forbidden-list semantics (upstream `check_secure`)
//!
//! Entries are matched against the (stripped) command line, in list order,
//! first match wins; every forbidden hit is a `"character"` violation, so
//! the message is always `lshell: forbidden character: "<entry>"` (even for
//! command-like entries). For the single characters `&` and `|` the scan
//! reproduces upstream's `re.findall(r"[^\{item}]\{item}[^\{item}]", line)`:
//! a hit needs an item occurrence with a *different* character on both
//! sides, so `&&` and `||` stay allowed while a singly used `&`/`|` is
//! denied (a trailing `&` at end-of-line does NOT match this regex — the
//! lookaround variant lives in `check_forbidden_chars`, a different
//! upstream function; noted so D5 does not "fix" this).
//!
//! # Line reconstruction
//!
//! The forbidden scan needs the whole line; the AST is the input, so the
//! scan runs over a faithful reconstruction (tokens joined with spaces,
//! operators/redirects/background/trailing-`;` re-inserted). Whitespace is
//! normalized (shlex round-trip), which can only differ from the raw input
//! inside message text (`{command}` slots); recorded as a coverage note for
//! the D5 full matrix.
//!
//! # Deny list (`Policy::denied`)
//!
//! Upstream 0.11.1 has **no** command-level deny key (grep over the pinned
//! tag: only path deny-roots). `Policy::denied` is the P11-agreed interface
//! field; `resolve()` (P5) leaves it empty for upstream-derived policies,
//! so verdict behaviour is bit-identical to upstream unless a policy
//! explicitly populates it. When populated, deny wins over allow and over
//! the allow-list check, reusing the upstream `forbidden command` message
//! and the counted-warning effect. Flagged for the reviewer/D5 as a
//! port-side extension needing confirmation before cut-over.
//!
//! # Strict mode
//!
//! Upstream `conf["strict"]` (default `0`, checkconfig.py) selects between
//! `warn_count("command", ...)` (counted, `forbidden command` message) and
//! `warn_unknown_syntax` (uncounted) on an allow-list miss. `Policy` (P11)
//! carries no strict field, so the card signature `verdict(ast, policy)`
//! evaluates the upstream *default* (non-strict) mode; the strict-aware
//! core is `verdict_with_strict` (same semantics, explicit flag), used by
//! the strict unit tests and by the phase-4 runner once P5 surfaces the
//! key. Interface note for the reviewer.
//!
//! # Behind the flag (D-T6)
//!
//! This module is a pure library seam; nothing in the default build's
//! runtime path calls it (`run()` only prints the version). The parse +
//! verdict seam the shell will use, `check_line`, is compiled **only**
//! under the `cutover` feature, which defaults OFF: merging this unit
//! changes no runtime behaviour until the CEO's cut-over.
//!
//! # Custom message overrides
//!
//! Upstream renders messages through `conf["messages"]` overrides
//! (`messages.get_message`). `Policy` carries no message overrides, so
//! verdict renders the `DEFAULT_MESSAGES` templates verbatim; override
//! rendering belongs to the conf layer (noted as a coverage gap).

use crate::config::resolve::Policy;
use crate::parser::CommandAst;

/// Why a verdict denied a line (the upstream `messagetype` vocabulary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// The command name is on the policy deny list (port-side extension,
    /// see module docs; empty in upstream-derived policies).
    DeniedCommand {
        /// The command name that hit the deny list.
        command: String,
    },
    /// A `forbidden` list entry matched the command line.
    Forbidden {
        /// The forbidden entry that matched (upstream `warn_count`
        /// `"character"` payload).
        item: String,
    },
    /// The `sudo` privilege-escalation limit rejected the subcommand.
    SudoCommand {
        /// The (reconstructed) line upstream would pass as `oline`.
        line: String,
        /// The sudo subcommand that missed `sudo_commands`; `None` when
        /// `sudo -u user` was given no command at all (fail-closed).
        sudocmd: Option<String>,
    },
    /// The command missed the allow list (both the full command line and
    /// the bare command name were checked, upstream order).
    CommandNotAllowed {
        /// Bare command name (the strict-mode `warn_count` payload).
        command: String,
        /// Full command line with arguments (the unknown-syntax payload).
        full_command: String,
    },
}

/// The counter effect a denial would have upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// Upstream `warn_count`: decrement the session `warning_counter` by 1
    /// (terminate the session when it drops below zero). Payload: the
    /// primary user-facing message.
    Counted(String),
    /// Upstream `warn_unknown_syntax` (non-strict): print the message to
    /// stderr, counter untouched. Payload: the message.
    Uncounted(String),
}

/// A verdict over one parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// `true` when the line passes every in-scope rule.
    pub allow: bool,
    /// The primary user-facing message upstream would emit for this
    /// decision (`None` when allowed). Rendered from the pinned
    /// `DEFAULT_MESSAGES` templates; owned `String` rather than the card's
    /// `&str` sketch because upstream messages interpolate the command.
    pub message: Option<String>,
    /// Why the line was denied (`None` when allowed).
    pub reason: Option<Reason>,
    /// The counter/message effect the session runner must apply
    /// (`None` when allowed).
    pub warning: Option<Warning>,
}

/// The result of applying a [`Warning`] to a session counter, mirroring
/// upstream `warn_count` / `warn_unknown_syntax` (sec.py).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarningEffect {
    /// New `warning_counter` value (unchanged on the uncounted path).
    pub counter: i32,
    /// `true` when the counter dropped below zero: upstream logs the
    /// session-termination message and `sys.exit(1)`s.
    pub terminate: bool,
    /// Messages in upstream emission order: the primary message first,
    /// then either the `warning: N violations remaining...` line or the
    /// `session terminated` line.
    pub messages: Vec<String>,
}

/// `lshell: warning: {remaining} {violation_label} remaining before
/// session termination` (messages.py `warning_remaining`); the label is
/// singular only at exactly 1 remaining.
pub fn warning_remaining_message(remaining: i32) -> String {
    let label = if remaining == 1 {
        "violation"
    } else {
        "violations"
    };
    format!(
        "lshell: warning: {} {} remaining before session termination",
        remaining, label
    )
}

/// Apply a verdict's [`Warning`] to the session `warning_counter`,
/// reproducing `sec.warn_count` / `sec.warn_unknown_syntax` exactly:
/// counted warnings decrement first and terminate below zero
/// (`lshell: session terminated: warning limit exceeded`); uncounted
/// warnings never touch the counter.
pub fn apply_warning(counter: i32, warning: &Warning) -> WarningEffect {
    match warning {
        Warning::Uncounted(message) => WarningEffect {
            counter,
            terminate: false,
            messages: vec![message.clone()],
        },
        Warning::Counted(primary) => {
            let next = counter - 1;
            if next < 0 {
                WarningEffect {
                    counter: next,
                    terminate: true,
                    messages: vec![
                        primary.clone(),
                        "lshell: session terminated: warning limit exceeded".to_string(),
                    ],
                }
            } else {
                WarningEffect {
                    counter: next,
                    terminate: false,
                    messages: vec![primary.clone(), warning_remaining_message(next)],
                }
            }
        }
    }
}

/// Upstream `_is_assignment_word`: `^[A-Za-z_][A-Za-z0-9_]*=.*$`.
fn is_assignment_word(word: &str) -> bool {
    let mut chars = word.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    for c in chars.by_ref() {
        if c == '=' {
            // `.*$` may be empty: the '=' alone ends the identifier.
            return true;
        }
        if !c.is_ascii_alphanumeric() && c != '_' {
            return false;
        }
    }
    false
}

/// Reconstruct a scan line from the AST: tokens per segment joined with
/// single spaces, with operators, redirects, background `&` and the
/// trailing `;` re-inserted (module docs: whitespace-normalization note).
fn reconstruct_line(ast: &CommandAst) -> String {
    let mut parts: Vec<String> = Vec::new();
    for segment in &ast.segments {
        if !segment.command.tokens.is_empty() {
            parts.push(segment.command.tokens.join(" "));
        }
        if let Some(redirect) = &segment.command.redirect {
            parts.push(format!("{} {}", redirect.op, redirect.target));
        }
        if segment.command.background {
            parts.push("&".to_string());
        }
        if let Some(operator) = segment.operator {
            parts.push(operator.as_str().to_string());
        }
    }
    if ast.trailing_semicolon {
        parts.push(";".to_string());
    }
    parts.join(" ")
}

/// Upstream `check_secure`'s single-character rule: a hit of `re.findall`
/// for `[^\{item}]\{item}[^\{item}]` — the item occurs with a different
/// (existing) character on both sides. Only `&` and `|` take this path.
fn contains_bare(line: &str, item: char) -> bool {
    let chars: Vec<char> = line.chars().collect();
    chars.iter().enumerate().any(|(i, &c)| {
        c == item && i > 0 && chars[i - 1] != item && i + 1 < chars.len() && chars[i + 1] != item
    })
}

/// Forbidden-list scan over the whole line, upstream `check_secure` order:
/// list order, first match wins, always a `"character"` violation.
fn scan_forbidden(line: &str, policy: &Policy) -> Option<String> {
    for item in &policy.forbidden {
        let hit = match item.as_str() {
            "&" | "|" => contains_bare(line, item.chars().next().expect("one char")),
            other => line.contains(other),
        };
        if hit {
            return Some(item.clone());
        }
    }
    None
}

/// `lshell: forbidden character: "{command}"` (messages.py
/// `forbidden_character`; the `{command}` slot carries the entry).
fn forbidden_character_message(item: &str) -> String {
    format!("lshell: forbidden character: \"{}\"", item)
}

/// `lshell: forbidden {messagetype}: "{command}"` via the generic template
/// (messages.py `forbidden_generic`; used for `"sudo command"`).
fn forbidden_generic_message(messagetype: &str, command: &str) -> String {
    format!("lshell: forbidden {}: \"{}\"", messagetype, command)
}

/// `lshell: unknown syntax: {command}` (messages.py `unknown_syntax`).
fn unknown_syntax_message(command: &str) -> String {
    format!("lshell: unknown syntax: {}", command)
}

/// `lshell: forbidden command: "{command}"` (messages.py
/// `forbidden_command`; the strict allow-list-miss message).
fn forbidden_command_message(command: &str) -> String {
    format!("lshell: forbidden command: \"{}\"", command)
}

/// Verdict over an already-parsed line, upstream **default** (non-strict)
/// mode — `conf["strict"]` defaults to 0 upstream (checkconfig.py), and
/// `Policy` (P11) carries no strict field (module docs, "Strict mode").
pub fn verdict(ast: &CommandAst, policy: &Policy) -> Verdict {
    verdict_with_strict(ast, policy, false)
}

/// Strict-aware core: identical to [`verdict`] except the allow-list-miss
/// path honours `strict` (upstream `check_secure`: strict counts the miss
/// as a forbidden command; non-strict emits unknown syntax uncounted).
pub fn verdict_with_strict(ast: &CommandAst, policy: &Policy, strict: bool) -> Verdict {
    let line = reconstruct_line(ast);

    // Forbidden-list scan (whole line, upstream runs it before segments).
    if let Some(item) = scan_forbidden(&line, policy) {
        let message = forbidden_character_message(&item);
        return Verdict {
            allow: false,
            message: Some(message.clone()),
            reason: Some(Reason::Forbidden { item }),
            warning: Some(Warning::Counted(message)),
        };
    }

    for segment in &ast.segments {
        // Upstream `_split_command_for_auth`: skip VAR=VALUE prefixes.
        let tokens = &segment.command.tokens;
        let mut index = 0;
        while index < tokens.len() && is_assignment_word(&tokens[index]) {
            index += 1;
        }
        if index >= tokens.len() {
            // Assignment-only segment: no command to check upstream.
            continue;
        }
        let command = &tokens[index];
        let args = &tokens[index + 1..];
        let full_command = std::iter::once(command.as_str())
            .chain(args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");

        // Deny list first (port-side extension; empty upstream, docs above).
        if !policy.denied.is_empty() && policy.denied.iter().any(|d| d == command) {
            let message = forbidden_command_message(command);
            return Verdict {
                allow: false,
                message: Some(message.clone()),
                reason: Some(Reason::DeniedCommand {
                    command: command.clone(),
                }),
                warning: Some(Warning::Counted(message)),
            };
        }

        // Privilege-escalation limit (upstream sudo branch).
        if command == "sudo" && !args.is_empty() {
            let sudocmd = if args[0] == "-u" {
                if args.len() < 3 {
                    // `sudo -u user` with no command: fail closed.
                    let message = forbidden_generic_message("sudo command", &line);
                    return Verdict {
                        allow: false,
                        message: Some(message.clone()),
                        reason: Some(Reason::SudoCommand {
                            line: line.clone(),
                            sudocmd: None,
                        }),
                        warning: Some(Warning::Counted(message)),
                    };
                }
                &args[2]
            } else {
                &args[0]
            };
            if !policy.sudo_commands.iter().any(|s| s == sudocmd) {
                let message = forbidden_generic_message("sudo command", &line);
                return Verdict {
                    allow: false,
                    message: Some(message.clone()),
                    reason: Some(Reason::SudoCommand {
                        line: line.clone(),
                        sudocmd: Some(sudocmd.clone()),
                    }),
                    warning: Some(Warning::Counted(message)),
                };
            }
        }

        // Allow list: full command line first, then the bare name; an
        // empty command name is skipped (upstream `and command`).
        if !command.is_empty()
            && !policy.allowed.iter().any(|a| a == &full_command)
            && !policy.allowed.iter().any(|a| a == command)
        {
            if strict {
                let message = forbidden_command_message(command);
                return Verdict {
                    allow: false,
                    message: Some(message.clone()),
                    reason: Some(Reason::CommandNotAllowed {
                        command: command.clone(),
                        full_command: full_command.clone(),
                    }),
                    warning: Some(Warning::Counted(message)),
                };
            }
            let message = unknown_syntax_message(&full_command);
            return Verdict {
                allow: false,
                message: Some(message.clone()),
                reason: Some(Reason::CommandNotAllowed {
                    command: command.clone(),
                    full_command: full_command.clone(),
                }),
                warning: Some(Warning::Uncounted(message)),
            };
        }
    }

    Verdict {
        allow: true,
        message: None,
        reason: None,
        warning: None,
    }
}

/// Phase-4 seam: parse then verdict, compiled **only** under the `cutover`
/// feature (D-T6) — default builds have no runtime path into the ported
/// authorizer, so merging this unit changes nothing at runtime.
#[cfg(feature = "cutover")]
pub fn check_line(
    line: &str,
    policy: &Policy,
    strict: bool,
) -> Result<Verdict, crate::parser::ParseError> {
    crate::parser::parse(line).map(|ast| verdict_with_strict(&ast, policy, strict))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::resolve::Policy;
    use crate::parser;

    /// Parse or panic: every test input below is upstream-green syntax.
    fn ast(line: &str) -> CommandAst {
        parser::parse(line).unwrap_or_else(|e| panic!("parse failed for {line:?}: {e}"))
    }

    fn policy(allowed: &[&str], forbidden: &[&str], sudo: &[&str]) -> Policy {
        Policy {
            allowed: allowed.iter().map(|s| s.to_string()).collect(),
            denied: Vec::new(),
            forbidden: forbidden.iter().map(|s| s.to_string()).collect(),
            sudo_commands: sudo.iter().map(|s| s.to_string()).collect(),
            ..Policy::default()
        }
    }

    fn denied(v: &Verdict) -> (&str, &Reason, &Warning) {
        assert!(!v.allow, "expected denial, got allow");
        let message = v
            .message
            .as_deref()
            .expect("denied verdict carries a message");
        let reason = v.reason.as_ref().expect("denied verdict carries a reason");
        let warning = v
            .warning
            .as_ref()
            .expect("denied verdict carries a warning");
        (message, reason, warning)
    }

    // Upstream test.conf (test/testfiles/test.conf): allowed
    // ['ls','echo','ll'], forbidden [';','&','|','`','>','<','$(','${'],
    // warning_counter 2, strict 0.

    /// test/test_unit.py::TestFunctions::test_03_checksecure_doublepipe:
    /// "U03 | double pipes should be allowed, even if pipe is forbidden" —
    /// `--forbidden=['|']`, `ls || ls` returns 0.
    #[test]
    fn u03_double_pipe_allowed_with_forbidden_pipe() {
        let p = policy(&["ls"], &["|"], &[]);
        assert!(verdict(&ast("ls || ls"), &p).allow);
    }

    /// test/test_unit.py::TestFunctions::test_04_checksecure_forbiddenpipe:
    /// `--forbidden=['|']`, `ls | ls` returns 1; message from
    /// messages.py forbidden_character: 'lshell: forbidden character: "|"'.
    #[test]
    fn u04_single_pipe_forbidden_denied() {
        let p = policy(&["ls"], &["|"], &[]);
        let v = verdict(&ast("ls | ls"), &p);
        let (message, reason, warning) = denied(&v);
        assert_eq!(message, "lshell: forbidden character: \"|\"");
        assert_eq!(reason, &Reason::Forbidden { item: "|".into() });
        assert_eq!(warning, &Warning::Counted(message.to_string()));
    }

    /// test/test_unit.py::TestFunctions::test_05_checksecure_forbiddenchar:
    /// `--forbidden=['l']`, `ls` returns 1 (substring match, any entry).
    #[test]
    fn u05_forbidden_substring_denied() {
        let p = policy(&["ls"], &["l"], &[]);
        let v = verdict(&ast("ls"), &p);
        let (message, _, _) = denied(&v);
        assert_eq!(message, "lshell: forbidden character: \"l\"");
    }

    /// test/test_unit.py::TestFunctions::test_06_checksecure_sudo_command:
    /// default test.conf (no `sudo_commands` key ⇒ upstream default `[]`,
    /// checkconfig.py), `sudo ls` returns 1. Upstream's sudo branch runs
    /// BEFORE the allow-list check and `warn_count` ignores strict, so the
    /// exact outcome is the generic sudo message, counted.
    #[test]
    fn u06_sudo_subcommand_not_in_empty_sudo_list() {
        let p = policy(&["ls", "echo", "ll"], &[], &[]);
        let v = verdict(&ast("sudo ls"), &p);
        let (message, reason, warning) = denied(&v);
        assert_eq!(message, "lshell: forbidden sudo command: \"sudo ls\"");
        assert_eq!(
            reason,
            &Reason::SudoCommand {
                line: "sudo ls".into(),
                sudocmd: Some("ls".into()),
            }
        );
        assert_eq!(warning, &Warning::Counted(message.to_string()));
    }

    /// test/test_unit.py::TestFunctions::test_07_checksecure_notallowed_command:
    /// `--allowed=['ls']`, `ll` returns 1.
    #[test]
    fn u07_command_not_in_allowed_denied() {
        let p = policy(&["ls"], &[], &[]);
        let v = verdict(&ast("ll"), &p);
        let (message, _, warning) = denied(&v);
        assert_eq!(message, "lshell: unknown syntax: ll");
        assert_eq!(warning, &Warning::Uncounted(message.to_string()));
    }

    /// test/test_config.py::TestConfig::test_59b_forbidden_remove_one:
    /// `--forbidden '[";"]'` expects stderr 'lshell: forbidden character:
    /// ";"' — exact warning text.
    #[test]
    fn f59b_forbidden_semicolon_exact_text() {
        let p = policy(&["ls"], &[";"], &[]);
        let v = verdict(&ast("ls; ls"), &p);
        let (message, _, _) = denied(&v);
        assert_eq!(message, "lshell: forbidden character: \";\"");
    }

    /// test/test_config.py::TestConfig::test_65 (denied output) +
    /// test/test_security_attack_surface_unit.py::
    /// test_check_secure_unknown_command_decrements_counter_when_strict:
    /// strict allow-list miss counts: 'lshell: forbidden command: "echo"'.
    #[test]
    fn strict_allow_miss_is_forbidden_command_counted() {
        let p = policy(&[], &[], &[]);
        let v = verdict_with_strict(&ast("echo"), &p, true);
        let (message, _, warning) = denied(&v);
        assert_eq!(message, "lshell: forbidden command: \"echo\"");
        assert_eq!(warning, &Warning::Counted(message.to_string()));
    }

    /// test/test_security_attack_surface_unit.py::
    /// test_check_secure_unknown_command_does_not_decrement_counter_when_not_strict:
    /// non-strict miss leaves the counter untouched, stderr carries
    /// 'lshell: unknown syntax: no_such_allowed_command'.
    #[test]
    fn nonstrict_allow_miss_is_uncounted_unknown_syntax() {
        let p = policy(&["echo"], &[], &[]);
        let v = verdict_with_strict(&ast("no_such_allowed_command"), &p, false);
        let (message, _, warning) = denied(&v);
        assert_eq!(message, "lshell: unknown syntax: no_such_allowed_command");
        let effect = apply_warning(2, warning);
        assert_eq!(effect.counter, 2, "uncounted warnings never decrement");
        assert!(!effect.terminate);
    }

    /// test/test_security_attack_surface_unit.py::
    /// test_check_secure_assignment_prefix_keeps_exact_command_matching:
    /// `--allowed=['echo ok']`: "A=1 echo ok" passes (full-command match
    /// after the VAR=VALUE prefix), "A=1 echo nope" returns 1.
    #[test]
    fn assignment_prefix_full_command_matching() {
        let p = policy(&["echo ok"], &[], &[]);
        assert!(verdict(&ast("A=1 echo ok"), &p).allow);
        let v = verdict(&ast("A=1 echo nope"), &p);
        let (message, _, _) = denied(&v);
        assert_eq!(message, "lshell: unknown syntax: echo nope");
    }

    /// test/test_security_attack_surface_unit.py::
    /// test_check_secure_assignment_prefix_with_sudo_still_checks_subcommand:
    /// allowed=['sudo'], sudo_commands=['ls']: "A=1 sudo ls" passes,
    /// "A=1 sudo cat /etc/passwd" returns 1 with the generic sudo message.
    #[test]
    fn sudo_subcommand_checked_after_assignment_prefix() {
        let p = policy(&["sudo"], &[], &["ls"]);
        assert!(verdict(&ast("A=1 sudo ls"), &p).allow);
        let v = verdict(&ast("A=1 sudo cat /etc/passwd"), &p);
        let (message, reason, warning) = denied(&v);
        assert_eq!(
            message,
            "lshell: forbidden sudo command: \"A=1 sudo cat /etc/passwd\""
        );
        assert_eq!(
            reason,
            &Reason::SudoCommand {
                line: "A=1 sudo cat /etc/passwd".into(),
                sudocmd: Some("cat".into()),
            }
        );
        assert_eq!(warning, &Warning::Counted(message.to_string()));
    }

    /// test/test_security_attack_surface_unit.py::
    /// test_check_secure_sudo_u_with_assignment_prefix_is_authorized:
    /// "A=1 sudo -u root ls" with sudo_commands=['ls'] passes.
    #[test]
    fn sudo_u_flag_allows_authorized_subcommand() {
        let p = policy(&["sudo"], &[], &["ls"]);
        assert!(verdict(&ast("A=1 sudo -u root ls"), &p).allow);
    }

    /// test/test_security_attack_surface_unit.py::
    /// test_check_secure_sudo_u_missing_command_fails_closed:
    /// "sudo -u root" (no command) returns 1 — fail closed.
    #[test]
    fn sudo_u_without_command_fails_closed() {
        let p = policy(&["sudo"], &[], &["ls"]);
        let v = verdict(&ast("sudo -u root"), &p);
        let (message, reason, _) = denied(&v);
        assert_eq!(message, "lshell: forbidden sudo command: \"sudo -u root\"");
        assert_eq!(
            reason,
            &Reason::SudoCommand {
                line: "sudo -u root".into(),
                sudocmd: None,
            }
        );
    }

    /// test/test_security_attack_surface_unit.py::
    /// test_check_forbidden_chars_allows_double_ampersand_when_single_forbidden
    /// (same intent as check_secure's compat rule): `&&` stays allowed
    /// when only `&` is forbidden.
    #[test]
    fn double_ampersand_allowed_when_single_forbidden() {
        let p = policy(&["echo"], &["&"], &[]);
        assert!(verdict(&ast("echo ok && echo still_ok"), &p).allow);
    }

    /// test/test_security_attack_surface_unit.py::
    /// test_check_forbidden_chars_blocks_single_ampersand — via the
    /// check_secure whole-line rule a *singly used* `&` (different chars
    /// on both sides) is denied. A bare background `&` suffix cannot carry
    /// both neighbours inside a parsed AST, so the observable case is a
    /// quoted `&` (the raw upstream line matches identically).
    #[test]
    fn single_ampersand_denied() {
        let p = policy(&["echo"], &["&"], &[]);
        let v = verdict(&ast("echo 'a & b'"), &p);
        let (message, _, _) = denied(&v);
        assert_eq!(message, "lshell: forbidden character: \"&\"");
    }

    /// Upstream nuance kept verbatim: check_secure's regex
    /// `[^\&]\&[^\&]` needs a char on BOTH sides, so a line ending in a
    /// single `&` does NOT match here (the lookaround variant lives in
    /// check_forbidden_chars — a different upstream function).
    #[test]
    fn trailing_ampersand_not_matched_by_check_secure_rule() {
        let p = policy(&["ls"], &["&"], &[]);
        assert!(verdict(&ast("ls &"), &p).allow);
    }

    /// Upstream Python `"" in line` is always true: an empty forbidden
    /// entry denies every line (parity of the substring semantics).
    #[test]
    fn empty_forbidden_entry_denies_everything() {
        let p = policy(&["ls"], &[""], &[]);
        assert!(!verdict(&ast("ls"), &p).allow);
    }

    /// Port-side extension (module docs): a populated deny list beats the
    /// allow list and reports the upstream forbidden-command text.
    #[test]
    fn deny_list_wins_over_allow_list() {
        let mut p = policy(&["rm", "ls"], &[], &[]);
        p.denied = vec!["rm".to_string()];
        let v = verdict(&ast("rm x"), &p);
        let (message, reason, _) = denied(&v);
        assert_eq!(message, "lshell: forbidden command: \"rm\"");
        assert_eq!(
            reason,
            &Reason::DeniedCommand {
                command: "rm".into()
            }
        );
    }

    /// allow path: empty verdict fields (message/reason/warning all None).
    #[test]
    fn allow_verdict_is_silent() {
        let p = policy(&["ls", "echo"], &[], &[]);
        let v = verdict(&ast("echo hi; ls"), &p);
        assert!(v.allow);
        assert_eq!(v.message, None);
        assert_eq!(v.reason, None);
        assert_eq!(v.warning, None);
    }

    // Counter semantics (sec.py warn_count / messages.py templates).

    /// warn_count at warning_counter=2: decrement to 1, stderr line
    /// 'lshell: warning: 1 violation remaining before session termination'
    /// (singular label at exactly 1).
    #[test]
    fn counted_warning_decrements_and_labels_singular_at_one() {
        let w = Warning::Counted("lshell: forbidden command: \"echo\"".into());
        let effect = apply_warning(2, &w);
        assert_eq!(effect.counter, 1);
        assert!(!effect.terminate);
        assert_eq!(
            effect.messages,
            vec![
                "lshell: forbidden command: \"echo\"".to_string(),
                "lshell: warning: 1 violation remaining before session termination".to_string(),
            ]
        );
    }

    /// warn_count at warning_counter=1: remaining 0 uses the plural
    /// label ('violations') — upstream `violation_label` logic verbatim.
    #[test]
    fn counted_warning_plural_label_at_zero_remaining() {
        let w = Warning::Counted("primary".into());
        let effect = apply_warning(1, &w);
        assert_eq!(effect.counter, 0);
        assert!(!effect.terminate);
        assert_eq!(
            effect.messages[1],
            "lshell: warning: 0 violations remaining before session termination"
        );
    }

    /// warn_count at warning_counter=0: counter drops below zero ⇒
    /// termination — primary message then 'lshell: session terminated:
    /// warning limit exceeded' (messages.py session_terminated), then
    /// sys.exit(1) upstream (the runner's job in phase 4).
    #[test]
    fn counted_warning_below_zero_terminates_session() {
        let w = Warning::Counted("primary".into());
        let effect = apply_warning(0, &w);
        assert_eq!(effect.counter, -1);
        assert!(effect.terminate);
        assert_eq!(
            effect.messages,
            vec![
                "primary".to_string(),
                "lshell: session terminated: warning limit exceeded".to_string(),
            ]
        );
    }

    /// warn_unknown_syntax never touches the counter, whatever its value.
    #[test]
    fn uncounted_warning_never_terminates() {
        let w = Warning::Uncounted("lshell: unknown syntax: x".into());
        for counter in [0, 1, 2] {
            let effect = apply_warning(counter, &w);
            assert_eq!(effect.counter, counter);
            assert!(!effect.terminate);
            assert_eq!(effect.messages, vec!["lshell: unknown syntax: x"]);
        }
    }

    // Zero-panic sweep: no input may panic the pure verdict (acceptance
    /// "zero panics"); odd/edge inputs across list rules.
    #[test]
    fn zero_panics_on_edge_inputs() {
        let policies = vec![
            Policy::default(),
            policy(&[], &[], &[]),
            policy(&[""], &[""], &[""]),
            policy(&["sudo"], &["&", "|", ";"], &["-u"]),
        ];
        let lines = [
            "",
            " ",
            "ls",
            "sudo",
            "sudo -u",
            "sudo -u root",
            "sudo -u root ls",
            "A=1",
            "A=1 B=2 ls",
            "=weird ls",
            "1x=2 ls",
            "ls && ls || ls ; ls",
            "ls > /tmp/f",
            "ls &",
            "echo $(cat /etc/passwd)",
            "echo `id`",
            "echo ${HOME}",
            "\"quoted\" ls",
            "'",
        ];
        for p in &policies {
            for line in &lines {
                // Parse failures are the parser's domain; only verdicts of
                // parsed ASTs are this module's contract.
                if let Ok(a) = parser::parse(line) {
                    let _ = verdict(&a, p);
                    let _ = verdict_with_strict(&a, p, true);
                }
            }
        }
        // And the total path over an empty AST.
        let v = verdict(&CommandAst::default(), &Policy::default());
        assert!(v.allow);
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use crate::config::resolve::Policy;
    use crate::parser;

    /// P6 benchmark (ignored; run with `cargo test --release
    /// bench_verdict_throughput -- --nocapture`): throughput of the pure
    /// verdict over a representative list-rule line. Pair with the
    /// Python-side timing recorded in the card's benchmark-noted gate.
    #[test]
    #[ignore]
    fn bench_verdict_throughput() {
        let policy = Policy {
            allowed: vec!["ls".into(), "echo".into()],
            forbidden: vec![";".into(), "&".into(), "|".into()],
            ..Policy::default()
        };
        let tree = parser::parse("echo hello && ls -la /tmp").unwrap();
        const N: u32 = 200_000;
        let start = std::time::Instant::now();
        let mut allow = 0usize;
        for _ in 0..N {
            if verdict(&tree, &policy).allow {
                allow += 1;
            }
        }
        let elapsed = start.elapsed();
        println!(
            "verdict: {} calls in {:.3} s ({:.1} ns/call, allow={})",
            N,
            elapsed.as_secs_f64(),
            elapsed.as_nanos() as f64 / N as f64,
            allow
        );
    }
}
