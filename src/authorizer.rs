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
//! 1. quoted-path extraction (`check_path`) — **landed with P9** (see the
//!    "P9: path/home_path ACLs" section below): `path_violation` /
//!    `verdict_with_paths`, injected-filesystem pure seam;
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
    /// A path token (or the current directory) missed the `path` ACL
    /// (P9): upstream `warn_count("path", ...)` — always counted, strict
    /// is not consulted (`sec.check_path`).
    PathViolation {
        /// The message payload upstream passed to `warn_count`: the raw
        /// token when wildcard expansion yielded no candidates (fail
        /// closed), otherwise the `_format_path_for_message`-formatted
        /// candidate (or current directory) that missed the ACL.
        path: String,
        /// `true` when the denial came from the current-directory check:
        /// upstream `check_path` then `os.chdir(conf["home_path"])` and
        /// refreshes the prompt — the runner must reproduce that effect
        /// (the home_path rule); the verdict itself only denies.
        cwd_denied: bool,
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

// ======================= P9: path/home_path ACLs (G3) =======================
//
// Upstream anchors (pinned 0.11.1, `eb1b1362`):
//
// * `lshell/engine/authorizer.py::_first_path_violation` — the canonical
//   runtime path check: it runs AFTER the per-command allow-list/sudo
//   loop, over the whole line, current-directory check last;
// * `lshell/sec.py` — `check_path`, `_path_tokens_from_line`,
//   `_looks_like_path_token`, `_grep_implicit_pattern_index` (the "regex
//   rule": grep-family implicit PATTERN args are patterns, not paths),
//   `expand_shell_wildcards` (filesystem expansion, fail-closed),
//   `_is_path_allowed` / `_is_path_within_base` / `_specificity` (the
//   canonical-prefix, most-specific-wins, ties-favor-deny ACL),
//   `_format_path_for_message` (trailing-slash message quirk);
// * `lshell/messages.py` — `forbidden_path`:
//   `lshell: forbidden path: "{command}"`; `sec.warn_count` counts it
//   regardless of strict.
//
// Fidelity seams (same philosophy as P6):
//
// 1. The verdict stays pure: wildcard/brace expansion and `os.path.isdir`
//    live behind the injected [`PathFs`] closures. The phase-4 runner
//    supplies the real `expand_shell_wildcards` equivalent; unit tests
//    replay recorded original verdicts through deterministic closures.
// 2. Token extraction runs over the AST (quotes already stripped by
//    shlex, segments pre-split) instead of re-shlexing the raw line; the
//    redirect target is re-inserted as an operand because upstream's
//    shlex sees it in the raw token stream. Operators and a background
//    `&` never look path-like, so the path-like set is unaffected.
// 3. The current directory is an input (`current_dir`, already realpath'd
//    by the caller); `None` skips the cwd check — upstream completion
//    mode (`check_path(..., completion=1)`).
// 4. `sec.check_secure`'s early quoted-literal scan (path check on
//    existing quoted literals, before the forbidden scan) is NOT merged
//    into `verdict`: that scan only fires on literals that also look
//    path-like, a subset of the final whole-line scan below, so only the
//    emission order relative to the forbidden scan differs — recorded as
//    a coverage gap for D5.
// 5. `Policy::regex_rules` (P11 interface field) has no upstream 0.11.1
//    config source (resolve() leaves it empty, P5); port-side enforcement
//    of arbitrary regex rules has no recorded upstream verdict to match,
//    so it stays inert here — the "regex rule" this card ports is
//    upstream's grep-pattern-aware path-token extraction. Flagged for
//    the reviewer like `denied`.
//
// Behind the flag (D-T6): these are pure library functions; nothing in
// the default build's runtime path calls them, and the runtime seam
// (`check_line`) stays `#[cfg(feature = "cutover")]`. Merging this unit
// changes no runtime behaviour until the CEO's cut-over.

/// Upstream `_looks_like_path_token`: the path-like heuristic over one
/// token (leading `/`, `.`, `~`; contains `/`, `\`, `*`, `?`, `[` or `]`).
fn looks_like_path_token(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if token.starts_with('/') || token.starts_with('.') || token.starts_with('~') {
        return true;
    }
    if token.contains('/') || token.contains('\\') {
        return true;
    }
    token.contains(['*', '?', '[', ']'])
}

/// Upstream `_grep_implicit_pattern_index`: the index of grep's implicit
/// PATTERN argument, or `None` when explicit pattern flags were used (or
/// no positional pattern is left). This is the "regex rule": a grep
/// pattern such as `\d{2}/[A-Za-z]{3}` or `--include=*.log` must never be
/// interpreted as a path operand.
fn grep_implicit_pattern_index(args: &[String]) -> Option<usize> {
    let mut has_explicit = false;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();

        if token == "--" {
            if !has_explicit && index + 1 < args.len() {
                return Some(index + 1);
            }
            return None;
        }

        if token == "-e" || token == "--regexp" || token == "-f" || token == "--file" {
            has_explicit = true;
            index += 2;
            continue;
        }

        if token.starts_with("--regexp=") || token.starts_with("--file=") {
            has_explicit = true;
            index += 1;
            continue;
        }

        // Compact short forms like -ePATTERN / -fFILE (Python's `len > 2`
        // counts characters, not bytes).
        if token.chars().count() > 2
            && token.starts_with('-')
            && matches!(token.chars().nth(1), Some('e') | Some('f'))
        {
            has_explicit = true;
            index += 1;
            continue;
        }

        if token.starts_with('-') && token != "-" {
            index += 1;
            continue;
        }

        if !has_explicit {
            return Some(index);
        }
        return None;
    }

    None
}

/// Upstream `_path_tokens_from_line`, over the parsed AST: per segment,
/// skip `VAR=VALUE` prefixes; `cd` checks only its first operand (even
/// without slashes); grep/egrep/fgrep/rgrep skip their implicit PATTERN
/// arg; other operands contribute the path-like tokens; a lone command
/// name contributes only when itself path-like (single-token/completion
/// mode).
pub fn path_tokens_from_ast(ast: &CommandAst) -> Vec<String> {
    let mut path_tokens = Vec::new();
    for segment in &ast.segments {
        let tokens = &segment.command.tokens;
        let mut index = 0;
        while index < tokens.len() && is_assignment_word(&tokens[index]) {
            index += 1;
        }
        if index >= tokens.len() {
            continue;
        }
        let command = &tokens[index];
        let args = &tokens[index + 1..];

        if command == "cd" {
            // `cd var` style operands are path targets even without slashes.
            if let Some(target) = args.first() {
                path_tokens.push(target.clone());
            }
            continue;
        }

        // Upstream's raw shlex sees a redirect target as an operand (a
        // lone `ls > f` has operands); the AST holds the redirect
        // separately (docs, fidelity seam 2). The operator itself never
        // looks path-like.
        let has_operands = !args.is_empty() || segment.command.redirect.is_some();

        if has_operands {
            let mut skip = None;
            if matches!(command.as_str(), "grep" | "egrep" | "fgrep" | "rgrep") {
                skip = grep_implicit_pattern_index(args);
            }
            for (idx, token) in args.iter().enumerate() {
                if Some(idx) == skip {
                    continue;
                }
                if looks_like_path_token(token) {
                    path_tokens.push(token.clone());
                }
            }
            if let Some(redirect) = &segment.command.redirect {
                if looks_like_path_token(&redirect.target) {
                    path_tokens.push(redirect.target.clone());
                }
            }
            continue;
        }

        // Single token mode: only path-like names are path tokens.
        if looks_like_path_token(command) {
            path_tokens.push(command.clone());
        }
    }
    path_tokens
}

/// Upstream `_is_path_within_base`: `os.path.commonpath([path, base]) ==
/// base` — component-wise (a canonical prefix, never a string prefix);
/// mixed absolute/relative raises `ValueError` upstream, ported as
/// `false` ("different mount semantics: treat as not matching").
fn is_path_within_base(path: &str, base: &str) -> bool {
    let path_abs = path.starts_with('/');
    let base_abs = base.starts_with('/');
    if path_abs != base_abs {
        return false;
    }
    let path_parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let base_parts: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    path_parts
        .iter()
        .zip(base_parts.iter())
        .take_while(|(a, b)| a == b)
        .count()
        == base_parts.len()
}

/// Upstream `_specificity`: `normpath`'d path-segment count; `/` scores 0
/// (roots arrive canonical from `resolve()`, so no `.`/`..` collapse is
/// needed here; Python's `//`-preserving normpath edge scores 0 either
/// way).
fn path_specificity(path: &str) -> i64 {
    if path == "/" {
        return 0;
    }
    path.split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .count() as i64
}

/// Upstream `_is_path_allowed`: the ACL precedence core — the G3
/// bypass-critical surface:
///
/// * empty allow-list ⇒ unrestricted unless a deny root matches;
/// * otherwise the most specific matching allow wins and ties favor deny
///   (`best_allow > best_deny`), preserving the historical expectation
///   `['/'] - ['/var'] + ['/var/log']`: `/var/log` allowed, `/var` denied.
pub fn is_path_allowed(
    candidate: &str,
    allowed_roots: &[std::path::PathBuf],
    denied_roots: &[std::path::PathBuf],
) -> bool {
    let allowed: Vec<&str> = allowed_roots
        .iter()
        .map(|p| p.to_str().unwrap_or(""))
        .collect();
    let denied: Vec<&str> = denied_roots
        .iter()
        .map(|p| p.to_str().unwrap_or(""))
        .collect();

    let matching_allows: Vec<&&str> = allowed
        .iter()
        .filter(|root| is_path_within_base(candidate, root))
        .collect();
    let matching_denies: Vec<&&str> = denied
        .iter()
        .filter(|root| is_path_within_base(candidate, root))
        .collect();

    // Legacy behavior: empty allow-list means unrestricted unless denied.
    if allowed.is_empty() {
        return matching_denies.is_empty();
    }
    if matching_allows.is_empty() {
        return false;
    }

    let best_allow = matching_allows
        .iter()
        .map(|root| path_specificity(root))
        .max()
        .unwrap_or(0);
    let best_deny = if matching_denies.is_empty() {
        -1
    } else {
        matching_denies
            .iter()
            .map(|root| path_specificity(root))
            .max()
            .unwrap_or(-1)
    };

    best_allow > best_deny
}

/// The filesystem probes the path verdict cannot make purely (docs,
/// fidelity seam 1).
pub struct PathFs<'a> {
    /// Upstream `expand_shell_wildcards`: one token → the candidate
    /// filesystem paths it expands to (expanduser/expandvars, brace
    /// expansion, recursive glob, each match realpath'd, deduped,
    /// unsorted). An **empty** Vec is upstream's fail-closed signal —
    /// malformed token (e.g. a NUL byte), unescaped extglob, failed brace
    /// expansion, or fan-out over `MAX_WILDCARD_MATCHES` — and the
    /// verdict then denies on the raw token itself.
    pub expand: &'a dyn Fn(&str) -> Vec<String>,
    /// Upstream `_format_path_for_message`'s `os.path.isdir` probe.
    pub is_dir: &'a dyn Fn(&str) -> bool,
}

/// `lshell: forbidden path: "{path}"` (messages.py `forbidden_path`; the
/// `{command}` slot carries the token/candidate/cwd payload).
fn forbidden_path_message(path: &str) -> String {
    format!("lshell: forbidden path: \"{}\"", path)
}

fn path_denial(payload: String, cwd_denied: bool) -> Verdict {
    let message = forbidden_path_message(&payload);
    Verdict {
        allow: false,
        message: Some(message.clone()),
        reason: Some(Reason::PathViolation {
            path: payload,
            cwd_denied,
        }),
        warning: Some(Warning::Counted(message)),
    }
}

/// Upstream `_format_path_for_message`: existing directories carry the
/// historical trailing slash in the message payload.
fn format_path_for_message(path: &str, fs: &PathFs) -> String {
    if (fs.is_dir)(path) && !path.ends_with('/') {
        format!("{}/", path)
    } else {
        path.to_string()
    }
}

/// The P9 enforcement, upstream `_first_path_violation` order: every path
/// token first (in line order), then the current directory. `None` when
/// every token expands to ACL-allowed candidates and `current_dir`
/// (already realpath'd by the caller; `None` skips the cwd check —
/// upstream completion mode) passes.
pub fn path_violation(
    ast: &CommandAst,
    policy: &Policy,
    fs: &PathFs,
    current_dir: Option<&str>,
) -> Option<Verdict> {
    for token in path_tokens_from_ast(ast) {
        let candidates = (fs.expand)(&token);
        if candidates.is_empty() {
            // Fail closed on the raw token (upstream: no candidates ⇒
            // `warn_count("path", item)`).
            return Some(path_denial(token, false));
        }
        for candidate in &candidates {
            if !is_path_allowed(candidate, &policy.path.allowed, &policy.path.denied) {
                let payload = format_path_for_message(candidate, fs);
                return Some(path_denial(payload, false));
            }
        }
    }

    if let Some(dir) = current_dir {
        if !is_path_allowed(dir, &policy.path.allowed, &policy.path.denied) {
            let payload = format_path_for_message(dir, fs);
            // Upstream then chdirs to `conf["home_path"]` (the home_path
            // rule) and refreshes the prompt — the runner's effect,
            // flagged for it via `cwd_denied`.
            return Some(path_denial(payload, true));
        }
    }

    None
}

/// Full verdict with the P9 path/home_path enforcement, upstream
/// `engine/authorizer.py::authorize` order: the list/sudo verdict first
/// (an allow-list miss returns before any path check), then the
/// whole-line path scan. Pure: the filesystem enters only via [`PathFs`].
pub fn verdict_with_paths(
    ast: &CommandAst,
    policy: &Policy,
    strict: bool,
    fs: &PathFs,
    current_dir: Option<&str>,
) -> Verdict {
    let base = verdict_with_strict(ast, policy, strict);
    if !base.allow {
        return base;
    }
    match path_violation(ast, policy, fs, current_dir) {
        Some(denied) => denied,
        None => base,
    }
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

    /// P9 benchmark (ignored; run with `cargo test --release
    /// bench_path_verdict_throughput -- --nocapture`): throughput of the
    /// full path-aware verdict (list rules + path-token extraction +
    /// ACL) over a representative line. Pair with the Python-side
    /// timing (`sec._path_tokens_from_line` + `sec._is_path_allowed`)
    /// recorded in the card's benchmark-noted gate.
    #[test]
    #[ignore]
    fn bench_path_verdict_throughput() {
        let policy = Policy {
            allowed: vec!["ls".into()],
            path: crate::config::resolve::PathRules {
                allowed: vec![std::path::PathBuf::from("/tmp")],
                denied: vec![],
                home_path: std::path::PathBuf::from("/home/u"),
            },
            ..Policy::default()
        };
        let tree = parser::parse("ls /tmp/file").unwrap();
        let fs = PathFs {
            expand: &|token: &str| vec![token.to_string()],
            is_dir: &|_: &str| false,
        };
        const N: u32 = 200_000;
        let start = std::time::Instant::now();
        let mut allow = 0usize;
        for _ in 0..N {
            if verdict_with_paths(&tree, &policy, false, &fs, Some("/tmp")).allow {
                allow += 1;
            }
        }
        let elapsed = start.elapsed();
        println!(
            "verdict_with_paths: {} calls in {:.3} s ({:.1} ns/call, allow={})",
            N,
            elapsed.as_secs_f64(),
            elapsed.as_nanos() as f64 / N as f64,
            allow
        );
    }
}

// ================= P9 seeded parity tests (replay of recorded cells) ========
//
// Every assertion below is a cell of the matrix recorded against the
// pinned Python original (`orig/lshell` @ 0.11.1, `eb1b1362`) on this
// host (D-T5): `sec._is_path_allowed` / `sec._path_tokens_from_line`
// ran directly (groups A/T), and `sec.check_path` ran over tempdir
// fixtures with stderr + `log.critical` capture (group E). The E cells
// replay here through a [`RecordedFs`] preloaded with the recorded
// expansions/isdir answers, so a divergence in the ported logic fails
// loudly. The recorder is reproducible from the card's parity-gate
// evidence.

#[cfg(test)]
mod p9_path_tests {
    use super::*;
    use crate::config::resolve::{PathRules, Policy};
    use crate::parser::{self, Command, Segment};

    /// Type aliases keeping the recorded-FS helpers under clippy's
    /// `type_complexity` threshold.
    type ExpandBox = Box<dyn Fn(&str) -> Vec<String>>;
    type IsDirBox = Box<dyn Fn(&str) -> bool>;

    /// A deterministic [`PathFs`] preloaded with recorded upstream
    /// answers: `expand` returns the recorded candidate list for a token
    /// (or the token itself — upstream: no glob match ⇒ realpath =
    /// pattern; `fail_closed` tokens return the empty list — upstream's
    /// malformed-token signal), `is_dir` the recorded existing-directory
    /// set.
    struct RecordedFs {
        expand: ExpandBox,
        is_dir: IsDirBox,
    }

    impl RecordedFs {
        fn new(
            expansions: Vec<(&'static str, Vec<String>)>,
            fail_closed: Vec<&'static str>,
            dirs: Vec<&'static str>,
        ) -> RecordedFs {
            RecordedFs {
                expand: Box::new(move |token: &str| {
                    if fail_closed.contains(&token) {
                        return Vec::new();
                    }
                    match expansions.iter().find(|(k, _)| *k == token) {
                        Some((_, candidates)) => candidates.clone(),
                        None => vec![token.to_string()],
                    }
                }),
                is_dir: Box::new(move |path: &str| dirs.contains(&path)),
            }
        }

        fn fs(&self) -> PathFs<'_> {
            PathFs {
                expand: &self.expand,
                is_dir: &self.is_dir,
            }
        }
    }

    fn rules(allow: &[&str], deny: &[&str]) -> PathRules {
        PathRules {
            allowed: allow.iter().map(|s| std::path::PathBuf::from(*s)).collect(),
            denied: deny.iter().map(|s| std::path::PathBuf::from(*s)).collect(),
            home_path: std::path::PathBuf::from("/T/home"),
        }
    }

    fn policy_with_paths(allowed: &[&str], allow: &[&str], deny: &[&str]) -> Policy {
        Policy {
            allowed: allowed.iter().map(|s| s.to_string()).collect(),
            path: rules(allow, deny),
            ..Policy::default()
        }
    }

    fn ast(line: &str) -> CommandAst {
        parser::parse(line).unwrap_or_else(|e| panic!("parse failed for {line:?}: {e}"))
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|t| t.to_string()).collect()
    }

    // ---- Group A: _is_path_allowed matrix (recorded: pure upstream) ----

    #[test]
    fn a_is_path_allowed_recorded_matrix() {
        use std::path::PathBuf;
        type ACase<'a> = (&'a str, &'a str, Vec<PathBuf>, Vec<PathBuf>, bool);
        let one = |v: &str| vec![PathBuf::from(v)];
        // id | candidate | allow | deny | recorded original verdict
        let cases: Vec<ACase> = vec![
            (
                "A1",
                "/tmp",
                vec![PathBuf::from("/home"), PathBuf::from("/var")],
                vec![],
                false,
            ),
            ("A2", "/var/log/x", vec![], one("/var"), false),
            ("A3", "/home/x", vec![], one("/var"), true),
            ("A4", "/", one("/"), one("/var"), true),
            ("A5", "/var", one("/"), one("/var"), false),
            (
                "A6",
                "/var/log",
                vec![PathBuf::from("/"), PathBuf::from("/var/log")],
                one("/var"),
                true,
            ),
            ("A7", "/tmp/allow-evil", one("/tmp/allow"), vec![], false),
            ("A8", "/var/log", one("/var/log"), one("/var/log"), false),
            ("A9", "/var/log/x", one("/"), one("/var/lib"), true),
        ];
        for (id, candidate, allow, deny, expected) in cases {
            assert_eq!(
                is_path_allowed(candidate, &allow, &deny),
                expected,
                "{id}: recorded original verdict mismatch"
            );
        }
    }

    // ---- Group T: _path_tokens_from_line matrix (recorded: pure upstream) ----

    #[test]
    fn t_path_tokens_recorded_matrix() {
        let cases: Vec<(&str, &str, Vec<&str>)> = vec![
            ("T1", "cd /tmp", vec!["/tmp"]),
            ("T2", "cd var", vec!["var"]),
            ("T3", "ls /etc/passwd", vec!["/etc/passwd"]),
            ("T4", "ls", vec![]),
            ("T5", "/tmp", vec!["/tmp"]),
            ("T6", "grep -P '\\d{2}/[A-Za-z]{3}' /T/f", vec!["/T/f"]),
            ("T7", "grep pat /T/f", vec!["/T/f"]),
            ("T8", "A=1 ls /tmp", vec!["/tmp"]),
            ("T9", "ls a b c", vec![]),
            ("T10", "echo ~", vec!["~"]),
            (
                "T11",
                "grep --include=*.log pattern dir/",
                vec!["--include=*.log", "dir/"],
            ),
            ("T12", "cd /a /b", vec!["/a"]),
            ("T13", "ls .hidden", vec![".hidden"]),
            ("T14", "grep -e PAT -f FILE /T/f", vec!["/T/f"]),
            ("T15", "grep -- --weird /T/f", vec!["/T/f"]),
            ("T16", "ls > /T/out", vec!["/T/out"]),
            ("T17", "echo plain", vec![]),
            ("T18", "ls /T/*.log", vec!["/T/*.log"]),
            ("T19", "cd", vec![]),
            ("T20", "A=1 sudo ls /tmp", vec!["/tmp"]),
        ];
        for (id, line, expected) in cases {
            let tokens = path_tokens_from_ast(&ast(line));
            assert_eq!(
                tokens,
                s(&expected),
                "{id}: recorded original token list mismatch for {line:?}"
            );
        }
    }

    // ---- Group E: check_path end-to-end (recorded: tempdir fixtures) ----
    //
    // Virtual tree: /T/allowed (dir), /T/blocked (dir), /T/home.
    // Recorded counter facts: every denial is a counted warn_count
    // ("path") (strict-irrelevant); at warning_counter 5 the stderr line
    // is 'lshell: warning: 4 violations remaining ...'.

    #[test]
    fn e1_cd_outside_allow_denied_with_dir_trailing_slash() {
        // E1 recorded: ret=1 delta=1 primary='.../blocked/'
        let p = policy_with_paths(&["cd"], &["/T/allowed", "/home"], &[]);
        let rec = RecordedFs::new(vec![("/T/blocked", s(&["/T/blocked"]))], vec![], vec!["/T/blocked"]);
        let v = path_violation(&ast("cd /T/blocked"), &p, &rec.fs(), Some("/T/allowed"))
            .expect("E1: recorded denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/T/blocked/\"")
        );
        assert_eq!(
            v.reason,
            Some(Reason::PathViolation {
                path: "/T/blocked/".into(),
                cwd_denied: false,
            })
        );
        // Recorded counter effect: 5 -> 4, '4 violations remaining'.
        let effect = apply_warning(5, v.warning.as_ref().unwrap());
        assert_eq!(effect.counter, 4);
        assert_eq!(
            effect.messages[1],
            "lshell: warning: 4 violations remaining before session termination"
        );
    }

    #[test]
    fn e2_allowed_cd_passes() {
        // E2 recorded: ret=0 delta=0, no messages.
        let p = policy_with_paths(&["cd"], &["/T", "/home"], &[]);
        let rec = RecordedFs::new(vec![("/T/allowed", s(&["/T/allowed"]))], vec![], vec!["/T/allowed"]);
        assert!(
            path_violation(&ast("cd /T/allowed"), &p, &rec.fs(), Some("/T/allowed")).is_none()
        );
    }

    #[test]
    fn e3_sibling_prefix_bypass_denied() {
        // E3 recorded: ret=1 payload '.../blockedx' (no trailing slash:
        // not an existing dir) — canonical prefix, not substring.
        let p = policy_with_paths(&["ls"], &["/T/allowed"], &[]);
        let rec = RecordedFs::new(vec![("/T/blockedx", s(&["/T/blockedx"]))], vec![], vec!["/T/allowed"]);
        let v = path_violation(&ast("ls /T/blockedx"), &p, &rec.fs(), Some("/T/allowed"))
            .expect("E3: recorded denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/T/blockedx\"")
        );
    }

    #[test]
    fn e4_glob_validates_every_match() {
        // E4 recorded: ret=1 payload '.../blocked/' — the first denied
        // candidate in expansion order wins.
        let p = policy_with_paths(&["ls"], &["/T/allowed"], &[]);
        let rec = RecordedFs::new(
            vec![("/T/*", s(&["/T/allowed", "/T/blocked"]))],
            vec![],
            vec!["/T/allowed", "/T/blocked"],
        );
        let v = path_violation(&ast("ls /T/*"), &p, &rec.fs(), Some("/T/allowed"))
            .expect("E4: recorded denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/T/blocked/\"")
        );
    }

    #[test]
    fn e5_grep_regex_argument_is_pattern_not_path() {
        // E5 recorded: ret=0 — the -P pattern (full of regex metachars)
        // is never path-checked; the log file is inside the allow.
        let p = policy_with_paths(&["grep"], &["/T/allowed"], &[]);
        let rec = RecordedFs::new(
            vec![("/T/allowed/f", s(&["/T/allowed/f"]))],
            vec![],
            vec!["/T/allowed"],
        );
        let line = r"grep -P '\[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}\s+(?:-|\+)\d{4}\].+UID=[\w.]+' /T/allowed/f";
        assert!(path_violation(&ast(line), &p, &rec.fs(), None).is_none());
    }

    #[test]
    fn e6_cwd_denied_flagged_for_home_reset() {
        // E6 recorded: ret=1 delta=1 payload '.../blocked/', then
        // os.chdir(conf["home_path"]) — the home_path rule.
        let p = policy_with_paths(&["echo"], &["/T/allowed"], &[]);
        let rec = RecordedFs::new(vec![], vec![], vec!["/T/blocked"]);
        let v = path_violation(&ast("echo hi"), &p, &rec.fs(), Some("/T/blocked"))
            .expect("E6: recorded cwd denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/T/blocked/\"")
        );
        assert_eq!(
            v.reason,
            Some(Reason::PathViolation {
                path: "/T/blocked/".into(),
                cwd_denied: true,
            })
        );
        // The runner's home_path rule: reset to policy.path.home_path.
        assert_eq!(p.path.home_path, std::path::PathBuf::from("/T/home"));
    }

    #[test]
    fn e7_brace_expansion_any_branch_denied() {
        // E7 recorded: ret=1 payload '.../blocked/'.
        let p = policy_with_paths(&["ls"], &["/T/allowed"], &[]);
        let rec = RecordedFs::new(
            vec![("/T/{allowed,blocked}", s(&["/T/allowed", "/T/blocked"]))],
            vec![],
            vec!["/T/allowed", "/T/blocked"],
        );
        let v =
            path_violation(&ast("ls /T/{allowed,blocked}"), &p, &rec.fs(), Some("/T/allowed"))
                .expect("E7: recorded denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/T/blocked/\"")
        );
    }

    #[test]
    fn e8_pipe_split_token_fail_closed_payload() {
        // E8 recorded: ret=1 payload '.../@(allowed' — upstream shlex
        // splits the operand at '|' and the first fragment is denied;
        // the port's parser splits identically (token list verified).
        let p = policy_with_paths(&["ls"], &["/T/allowed"], &[]);
        let rec = RecordedFs::new(
            vec![("/T/@(allowed", s(&["/T/@(allowed"]))],
            vec![],
            vec!["/T/allowed"],
        );
        let v =
            path_violation(&ast("ls /T/@(allowed|blocked)"), &p, &rec.fs(), Some("/T/allowed"))
                .expect("E8: recorded denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/T/@(allowed\"")
        );
    }

    #[test]
    fn e9_nul_byte_fail_closes_on_raw_token() {
        // E9/E14 recorded: ret=1, payload the raw NUL-bearing token, no
        // crash. The P3 parser strips NUL (clean_input), so the pure AST
        // verdict cannot observe it — the recorded fail-closed cell
        // replays through a hand-built AST carrying the raw token (the
        // phase-4 executor's raw-line re-check is the runtime home of
        // this rule; recorded as a parity gap on the AST seam).
        let p = policy_with_paths(&["ls"], &["/tmp"], &[]);
        let hand = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: vec!["ls".into(), "/tmp/\u{0}crash".into()],
                    redirect: None,
                    background: false,
                },
                operator: None,
            }],
            trailing_semicolon: false,
        };
        let rec = RecordedFs::new(vec![], vec!["/tmp/\u{0}crash"], vec!["/tmp"]);
        let v = path_violation(&hand, &p, &rec.fs(), None).expect("E9: recorded denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/tmp/\u{0}crash\"")
        );
    }

    #[test]
    fn e10_e11_single_token_completion_mode() {
        // E10 recorded: ret=0 (/var/log under allow /home|/var);
        // E11 recorded: ret=1 (denied under allow /home|/tmp).
        let rec = RecordedFs::new(vec![("/var/log", s(&["/var/log"]))], vec![], vec![]);
        let allowed = policy_with_paths(&[], &["/home", "/var"], &[]);
        assert!(path_violation(&ast("/var/log"), &allowed, &rec.fs(), None).is_none());
        let denied = policy_with_paths(&[], &["/home", "/tmp"], &[]);
        let v = path_violation(&ast("/var/log"), &denied, &rec.fs(), None)
            .expect("E11: recorded denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/var/log\"")
        );
    }

    #[test]
    fn e12_cwd_denied_message_trailing_slash() {
        // E12 recorded: ret=1 delta=1 payload '.../blocked/' (cwd check).
        let p = policy_with_paths(&["echo"], &["/T/allowed"], &[]);
        let rec = RecordedFs::new(vec![], vec![], vec!["/T/blocked"]);
        let v = path_violation(&ast("echo hi"), &p, &rec.fs(), Some("/T/blocked"))
            .expect("E12: recorded cwd denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/T/blocked/\"")
        );
        assert!(matches!(
            v.reason,
            Some(Reason::PathViolation { cwd_denied: true, .. })
        ));
    }

    #[test]
    fn e14_fail_closed_raw_token_non_completion() {
        // E14 recorded: ret=1 delta=1, counted, payload raw token.
        let p = policy_with_paths(&["ls"], &["/tmp"], &[]);
        let hand = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: vec!["ls".into(), "/tmp/\u{0}crash".into()],
                    redirect: None,
                    background: false,
                },
                operator: None,
            }],
            trailing_semicolon: false,
        };
        let rec = RecordedFs::new(vec![], vec!["/tmp/\u{0}crash"], vec![]);
        let v =
            path_violation(&hand, &p, &rec.fs(), Some("/tmp")).expect("E14: recorded denial");
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/tmp/\u{0}crash\"")
        );
        assert_eq!(v.warning, Some(Warning::Counted(v.message.clone().unwrap())));
    }

    // ---- Order + integration (upstream engine/authorizer.py::authorize) ----

    #[test]
    fn allow_list_miss_returns_before_path_check() {
        // Upstream authorize(): the per-command loop (unknown syntax)
        // returns before the whole-line path scan.
        let p = policy_with_paths(&["ls"], &["/T/allowed"], &[]);
        let rec = RecordedFs::new(vec![], vec![], vec![]);
        let v = verdict_with_paths(&ast("rm /T/blocked"), &p, false, &rec.fs(), None);
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: unknown syntax: rm /T/blocked")
        );
        assert!(matches!(v.reason, Some(Reason::CommandNotAllowed { .. })));
    }

    #[test]
    fn allowed_command_with_denied_path_is_path_denial() {
        let p = policy_with_paths(&["ls"], &["/T/allowed"], &[]);
        let rec = RecordedFs::new(vec![("/T/blocked", s(&["/T/blocked"]))], vec![], vec!["/T/blocked"]);
        let v = verdict_with_paths(&ast("ls /T/blocked"), &p, false, &rec.fs(), None);
        assert!(!v.allow);
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden path: \"/T/blocked/\"")
        );
        assert!(matches!(
            v.reason,
            Some(Reason::PathViolation { cwd_denied: false, .. })
        ));
    }

    #[test]
    fn forbidden_scan_still_wins_over_path_denial() {
        // P6 order preserved: the forbidden list runs before segments
        // and the path scan (upstream check_forbidden_chars precedes the
        // final _first_path_violation).
        let mut p = policy_with_paths(&["ls"], &["/T/allowed"], &[]);
        p.forbidden = vec!["/T".into()];
        let rec = RecordedFs::new(vec![], vec![], vec![]);
        let v = verdict_with_paths(&ast("ls /T/blocked"), &p, false, &rec.fs(), None);
        assert_eq!(
            v.message.as_deref(),
            Some("lshell: forbidden character: \"/T\"")
        );
    }

    /// Zero-panic sweep over the P9 surface: no policy/token shape may
    /// panic the pure path verdict.
    #[test]
    fn p9_zero_panics_on_edge_inputs() {
        let policies = vec![
            Policy::default(),
            policy_with_paths(&[], &[], &[]),
            policy_with_paths(&[""], &[""], &[""]),
            policy_with_paths(&["ls"], &["/"], &["/"]),
        ];
        let lines = [
            "cd",
            "cd /",
            "cd //",
            "ls",
            "ls /",
            "ls ''",
            "grep",
            "grep -e",
            "grep -- ",
            "grep -f",
            "ls > /tmp/f",
            "ls >> /tmp/f",
        ];
        for p in &policies {
            for line in &lines {
                if let Ok(a) = parser::parse(line) {
                    let rec = RecordedFs::new(vec![], vec![], vec![]);
                    let _ = path_violation(&a, p, &rec.fs(), Some("/"));
                    let _ = verdict_with_paths(&a, p, true, &rec.fs(), None);
                }
            }
        }
    }
}
