//! Precedence resolution: user > group > default, +/- list edit semantics.
//!
//! This card (P11) is interface-first: it defines only the `Policy` type —
//! the resolved rule set the authorizer consumes. The `resolve()` function
//! that builds a `Policy` from parsed config sections lands in P5 (phase 3);
//! nothing here performs resolution or carries any behaviour.
//!
//! Field set is agreed with P6/P9's verdict() signature
//! (`verdict(ast: &CommandAst, policy: &Policy) -> Verdict`), so the
//! authorizer consumes `Policy` by reference with no same-phase type
//! dependency. Names mirror upstream 0.11.1 runtime policy keys
//! (pinned tag `eb1b1362`, `lshell/policy.py` / `lshell/containment.py`);
//! any divergence from upstream semantics would be a defect, not a feature.

use std::path::PathBuf;

/// Resolved runtime limits for one shell session (upstream
/// `containment.RUNTIME_LIMIT_INT_KEYS`). `0` means unlimited, matching
/// upstream's "Unlimited" rendering for non-positive values; resolution
/// rejects negative values (validated in P5, not here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Limits {
    /// Upstream `max_sessions_per_user`.
    pub max_sessions_per_user: u32,
    /// Upstream `max_background_jobs`.
    pub max_background_jobs: u32,
    /// Upstream `command_timeout` (seconds).
    pub command_timeout: u32,
    /// Upstream `max_processes`.
    pub max_processes: u32,
}

/// Path/home_path ACL (upstream `path` + `home_path` keys). The allow/deny
/// sets are absolute, canonicalized paths; the authorizer (P9) checks command
/// path tokens against them. `home_path` is always appended to the allowed
/// set by `resolve()` (P5), mirroring upstream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PathRules {
    /// Allowed path prefixes (upstream `path` allow half).
    pub allowed: Vec<PathBuf>,
    /// Denied path prefixes (upstream `path` deny half).
    pub denied: Vec<PathBuf>,
    /// User home directory (upstream `home_path`, `%u` already expanded by P5).
    pub home_path: PathBuf,
}

/// A regex rule applied to a command line (P9's regex surface). Patterns are
/// stored as raw text here; validation and compilation happen at the boundary
/// in `resolve()` (P5) and the authorizer (P9) — never here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexRule {
    /// Command the rule applies to; `None` applies to every command.
    pub command: Option<String>,
    /// Raw pattern text, validated by the config boundary before storage.
    pub pattern: String,
}

/// The resolved rule set: what the authorizer is allowed to enforce.
///
/// Pure data — constructed by `resolve()` (P5, phase 3), consumed by
/// reference from `src/authorizer.rs` (P6/P9). No resolution logic, no
/// behaviour, no I/O.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    /// Allow list of command names (upstream `allowed`).
    pub allowed: Vec<String>,
    /// Deny list of command names (upstream deny semantics).
    pub denied: Vec<String>,
    /// Forbidden commands and characters (upstream `forbidden`).
    pub forbidden: Vec<String>,
    /// Path/home_path ACLs (upstream `path`, `home_path`).
    pub path: PathRules,
    /// Regex rules over command lines (P9 surface).
    pub regex_rules: Vec<RegexRule>,
    /// Privilege-escalation allow list (upstream `sudo_commands`).
    pub sudo_commands: Vec<String>,
    /// Per-command / per-session runtime limits (upstream containment keys).
    pub limits: Limits,
}