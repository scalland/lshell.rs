//! Precedence resolution: user > group > default, +/- list edit semantics.
//!
//! P5 (phase 3): the resolution implementation. `resolve()` consumes the
//! [`RawConfig`] parsed by `config::parse` (P2) and fills the [`Policy`]
//! struct below — the interface P11 agreed with P6/P9's `verdict()`
//! signature — resolving the effective policy the authorizer consumes:
//! section precedence (user > group > default, primary group winning),
//! `+`/`-` list edit semantics, `all` expansion, the `path` allow/deny
//! assembly (with `home_path` appended), `%u` home expansion, and the
//! containment runtime limits.
//!
//! Ported from the pinned upstream 0.11.1 source (tag `eb1b1362`):
//! * `lshell/checkconfig.py` — `get_config` / `get_config_sub` (section
//!   precedence + merge), `minusplus`, `expand_all`, `get_config_user`
//!   (home_path/path/limits build);
//! * `lshell/configschema.py` — `parse_config_value` / `is_all_literal`
//!   (value schema; the literal-list subset needed by resolution);
//! * `lshell/containment.py` — `RUNTIME_LIMIT_INT_KEYS`,
//!   `validate_runtime_config` / `get_runtime_limits` (non-negative ints);
//! * `lshell/variables.py` — `required_config`;
//! * `lshell/sec.py` — `_split_path_acl_entries` (path ACL string form).
//!
//! Fidelity notes:
//! * upstream logs some conditions and exits; here fatal conditions are
//!   [`ResolveError`] values whose message is the upstream exception text
//!   (the `lshell: config: ` log prefix belongs to the logging layer, not
//!   the message). Non-fatal log lines (ignored `-['x']` removals, missing
//!   PATH entries) come back as `warnings` — never a panic.
//! * the runtime augmentation `get_config_user` performs AFTER resolution
//!   (appending `builtincmd.builtins_list`, the `policy_commands` filter,
//!   the sudo `all`-expansion, `allowed_cmd_path` scanning, WinSCP mode)
//!   belongs to the runtime wiring card (behind the `cutover` flag); this
//!   module resolves the config-file layer only, so `Policy` carries the
//!   config-effective values. `denied` (command deny list) and
//!   `regex_rules` have no upstream 0.11.1 config source and stay empty.
//! * intermediate `str(list)` round-trips upstream (`minusplus` stringifies
//!   and the build phase re-parses) are an implementation detail; the typed
//!   internal representation is equivalent at the final-`Policy` boundary.
//!   `list(set(...))` dedup (DEDUP_LIST_KEYS) is order-nondeterministic in
//!   Python; the port dedups by first occurrence.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::parse::RawConfig;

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

/// A fatal resolution failure. The message is the upstream exception text
/// (e.g. `'allowed' must be a list`, `Missing parameter 'forbidden' in
/// [alice] or [default]`); the runtime logging layer adds the
/// `lshell: config: ` prefix and exits, exactly as upstream does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveError {
    message: String,
}

impl ResolveError {
    /// The message, byte-identical to the upstream exception text.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ResolveError {}

/// Non-fatal upstream log lines raised during resolution (ignored `-['x']`
/// removals, missing `PATH` entries). The runtime card logs these; they
/// never change the resolved `Policy`.
pub type Warnings = Vec<String>;

/// Keys whose config values take `+`/`-` merge tokens (upstream
/// `checkconfig.get_config_sub` merge-key list).
pub const MERGE_LIST_KEYS: [&str; 6] = [
    "path",
    "overssh",
    "allowed",
    "allowed_shell_escape",
    "allowed_file_extensions",
    "forbidden",
];

/// `variables.required_config` (pinned 0.11.1): resolution fails when one
/// of these is missing from the merged config.
const REQUIRED_CONFIG: [&str; 3] = ["allowed", "forbidden", "warning_counter"];

/// `configschema.DEDUP_LIST_KEYS` — values are deduplicated (upstream
/// `list(set(...))`; the port keeps first-occurrence order).
const DEDUP_LIST_KEYS: [&str; 6] = [
    "allowed",
    "allowed_shell_escape",
    "allowed_file_extensions",
    "forbidden",
    "overssh",
    "sudo_commands",
];

/// `configschema.STRING_VALUE_KEYS` — bare (unquoted) values pass through
/// as strings instead of failing literal parsing.
const STRING_VALUE_KEYS: [&str; 9] = [
    "intro",
    "prompt",
    "home_path",
    "env_path",
    "history_file",
    "path_noexec",
    "scpforce",
    "logfilename",
    "syslogname",
];

/// `checkconfig.expand_all` builtin seed list (pinned order).
const SHELL_BUILTINS_FOR_ALL: [&str; 22] = [
    "bg", "break", "case", "cd", "continue", "eval", "exec", "exit", "fg", "if", "jobs", "kill",
    "login", "logout", "set", "shift", "stop", "suspend", "umask", "unset", "wait", "while",
];

// ---------------------------------------------------------------------------
// Python-fidelity value helpers (configschema / re.split semantics)
// ---------------------------------------------------------------------------

/// `True` for every character Python's `str.isspace()` accepts.
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `str.strip()`.
fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

/// Python `re` `\s`: ASCII whitespace only.
fn is_re_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0c' | '\x0b')
}

/// `configschema.is_all_literal`: the value denotes the literal `all`.
fn is_all_literal(raw: &str) -> bool {
    matches!(py_strip(raw), "all" | "'all'" | "\"all\"")
}

/// One `((?:\+|-)\s*\[[^\]]+\])` regex match: an operator, optional ASCII
/// whitespace, then a bracketed non-empty body with no `]` inside.
fn find_merge_token(s: &str) -> Option<(usize, usize)> {
    let chars = s.char_indices().collect::<Vec<_>>();
    let mut i = 0;
    while i < chars.len() {
        let (idx, c) = chars[i];
        if c == '+' || c == '-' {
            let mut j = i + 1;
            while j < chars.len() && is_re_space(chars[j].1) {
                j += 1;
            }
            if j < chars.len() && chars[j].1 == '[' {
                let mut k = j + 1;
                while k < chars.len() && chars[k].1 != ']' {
                    k += 1;
                }
                if k > j + 1 && k < chars.len() {
                    // `[^\]]+` needs >=1 char and the `]` must close it.
                    return Some((idx, chars[k].0 + 1));
                }
            }
        }
        i += 1;
    }
    None
}

/// `re.split(r"((?:\+|-)\s*\[[^\]]+\])", value)`: alternating
/// non-match / match segments, empty segments included (so a value with no
/// match splits to a single-element vec, matching `len(split) > 1`).
fn split_merge_tokens(value: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = value;
    while let Some((start, end)) = find_merge_token(rest) {
        parts.push(rest[..start].to_string());
        parts.push(rest[start..end].to_string());
        rest = &rest[end..];
    }
    parts.push(rest.to_string());
    parts
}

/// One list element parsed from a Python list literal.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ListEntry {
    Str(String),
    /// Any other literal (int, float, bool, None, ...): fails the
    /// "list entries must be strings" check for list-of-string keys.
    Other,
}

/// A parsed config value (the `configschema.parse_config_value` subset
/// resolution needs: list literals, ints, quoted strings, bare strings for
/// STRING_VALUE_KEYS).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Parsed {
    List(Vec<ListEntry>),
    Int(i64),
    /// A float / other scalar literal: fails every int check upstream.
    Scalar,
    Str(String),
}

/// Unescape a Python string-literal body (the escapes config values
/// realistically carry: `\\`, `\'`, `\"`, `\n`, `\r`, `\t`; anything else
/// keeps the character without the backslash — an approximation, noted for
/// the parity reviewer).
fn unescape(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Parse a quoted string literal (`'...'` or `"..."`); `None` when the text
/// is not such a literal.
fn parse_string_literal(text: &str) -> Option<String> {
    let t = py_strip(text);
    if t.len() < 2 {
        return None;
    }
    let quote = t.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    if !t.ends_with(quote) {
        return None;
    }
    let body = &t[1..t.len() - quote.len_utf8()];
    // A bare quote pair ("''") is the empty string; an unescaped same quote
    // inside would make literal_eval fail — reject it (Invalid value).
    if body.contains(quote) {
        return None;
    }
    Some(unescape(body))
}

/// Python `int(text)` for the plain decimal case (optional sign, digits,
/// single underscores between digits).
fn parse_py_int(text: &str) -> Option<i64> {
    let t = py_strip(text);
    let (sign, digits) = match t.strip_prefix('-') {
        Some(d) => (-1i64, d),
        None => (1i64, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        return None;
    }
    let mut clean = String::new();
    let mut prev_underscore = true;
    for c in digits.chars() {
        if c == '_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
        } else {
            clean.push(c);
            prev_underscore = false;
        }
    }
    if prev_underscore || clean.is_empty() {
        return None;
    }
    let value: i64 = clean.parse().ok()?;
    Some(sign * value)
}

/// Parse one list element: a string literal, or a non-string scalar
/// (ints fail the "entries must be strings" check; anything unparseable
/// fails literal parsing entirely).
fn parse_list_element(text: &str) -> Option<ListEntry> {
    let t = py_strip(text);
    if t.is_empty() {
        return None;
    }
    if let Some(s) = parse_string_literal(t) {
        return Some(ListEntry::Str(s));
    }
    if parse_py_int(t).is_some() {
        return Some(ListEntry::Other);
    }
    None
}

/// Parse a Python list literal of scalars (`['a', "b", 1]`), splitting on
/// top-level commas only (quoted elements may contain commas).
fn parse_list_literal(text: &str) -> Option<Vec<ListEntry>> {
    let t = py_strip(text);
    let inner = t.strip_prefix('[')?.strip_suffix(']')?;
    let mut entries = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in inner.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if quote.is_some() => {
                current.push(c);
                escaped = true;
            }
            q @ ('\'' | '"') if quote.is_none() => {
                quote = Some(q);
                current.push(c);
            }
            q @ ('\'' | '"') if quote == Some(q) => {
                quote = None;
                current.push(c);
            }
            ',' if quote.is_none() => {
                entries.push(parse_list_element(&current)?);
                current.clear();
            }
            _ => current.push(c),
        }
    }
    if quote.is_some() {
        return None;
    }
    if py_strip(&current).is_empty() {
        // `[]` / `[ ]` is the empty list; a trailing comma (`['a',]`) is
        // valid Python; `[, …]` elements fail in parse_list_element.
        if !entries.is_empty() {
            return Some(entries);
        }
        if !inner.trim().is_empty() {
            return None;
        }
        return Some(vec![]);
    }
    entries.push(parse_list_element(&current)?);
    Some(entries)
}

fn err(message: impl Into<String>) -> ResolveError {
    ResolveError {
        message: message.into(),
    }
}

/// `configschema.parse_config_value` (the resolution-relevant subset):
/// literal list / int / quoted-string parsing, bare-string passthrough for
/// STRING_VALUE_KEYS, and the upstream error messages.
fn parse_value(value: &str, key: &str) -> Result<Parsed, ResolveError> {
    // Early return for allowed/sudo_commands set to the literal 'all'.
    if (key == "allowed" || key == "sudo_commands") && is_all_literal(value) {
        return Ok(Parsed::Str("all".to_string()));
    }
    let t = py_strip(value);
    if let Some(list) = parse_list_literal(t) {
        return Ok(Parsed::List(list));
    }
    if let Some(n) = parse_py_int(t) {
        return Ok(Parsed::Int(n));
    }
    // A float (or other non-string scalar) literal evaluates fine but fails
    // every downstream type check ("must be an integer", "must be a list",
    // "must be a string") — model it as Scalar. `inf`/`NaN` are Names to
    // literal_eval, so they must NOT match: only digit/./e/E/+/- text.
    let float_like = !t.is_empty()
        && t.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-'))
        && t.contains(['.', 'e', 'E']);
    if float_like && t.parse::<f64>().is_ok() {
        return Ok(Parsed::Scalar);
    }
    if let Some(s) = parse_string_literal(t) {
        return Ok(Parsed::Str(s));
    }
    // literal_eval failed: STRING_VALUE_KEYS pass the bare text through;
    // everything else is fatal. Upstream distinguishes SyntaxError
    // ("Incomplete {key} field") from ValueError ("Invalid value for
    // '{key}'"): an unterminated list/quote is a SyntaxError, an
    // unparseable scalar is a ValueError.
    if STRING_VALUE_KEYS.contains(&key) {
        return Ok(Parsed::Str(t.to_string()));
    }
    let opens = t.matches('[').count();
    let closes = t.matches(']').count();
    let unterminated_list = opens > closes;
    let unterminated_quote = matches!(t.chars().next(), Some('\'') | Some('"'))
        && !t[1..].ends_with(t.chars().next().unwrap());
    if unterminated_list || unterminated_quote {
        return Err(err(format!(
            "Incomplete {} field in configuration file",
            key
        )));
    }
    Err(err(format!(
        "Invalid value for '{}' in configuration file",
        key
    )))
}

/// Stable `list(set(...))` dedup: keep first occurrence, drop later
/// duplicates. Python's set() order is process-nondeterministic; the port
/// uses stable first-occurrence order (parity criterion: membership).
fn dedup_list_keys(out: &mut Vec<String>) {
    let mut deduped: Vec<String> = Vec::with_capacity(out.len());
    for item in out.drain(..) {
        if !deduped.contains(&item) {
            deduped.push(item);
        }
    }
    *out = deduped;
}

/// Enforce "must be a list" + "list entries must be strings" + DEDUP.
fn checked_list(parsed: Parsed, key: &str) -> Result<Vec<String>, ResolveError> {
    let entries = match parsed {
        Parsed::List(entries) => entries,
        _ => return Err(err(format!("'{}' must be a list", key))),
    };
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        match entry {
            ListEntry::Str(s) => out.push(s),
            ListEntry::Other => return Err(err(format!("'{}' list entries must be strings", key))),
        }
    }
    // Upstream dedups (`list(set(...))`, DEDUP_LIST_KEYS) inside EVERY
    // parse_config_value call — merge time included — so the port dedups
    // here too.
    if DEDUP_LIST_KEYS.contains(&key) {
        dedup_list_keys(&mut out);
    }
    Ok(out)
}

/// Enforce "must be an integer" (upstream INT_VALUE_KEYS / containment).
fn checked_int(parsed: Parsed, key: &str) -> Result<i64, ResolveError> {
    match parsed {
        Parsed::Int(n) => Ok(n),
        _ => Err(err(format!("'{}' must be an integer", key))),
    }
}

/// Enforce "must be a string" (upstream STRING_VALUE_KEYS), including the
/// double-quoted-literal re-eval upstream performs on string results.
fn checked_str(parsed: Parsed, key: &str) -> Result<String, ResolveError> {
    let s = match parsed {
        Parsed::Str(s) => s,
        _ => return Err(err(format!("'{}' must be a string", key))),
    };
    if let Some(inner) = parse_string_literal(&s) {
        // `_is_string_literal(evaluated)` → literal_eval again.
        return Ok(inner);
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// Filesystem / path fidelity helpers (os.path, glob, os.access)
// ---------------------------------------------------------------------------

/// `os.path.normpath` (POSIX): collapses `//`, resolves `.`/`..`, drops
/// trailing slashes, keeps exactly two leading slashes.
fn py_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let absolute = path.starts_with('/');
    let double_slash = path.starts_with("//") && !path.starts_with("///");
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut res = String::new();
    if absolute {
        res.push('/');
    } else if double_slash {
        res.push_str("//");
    }
    res.push_str(&out.join("/"));
    if res.is_empty() {
        // "a/.." and "" collapse to "." in Python; "/" stays "/".
        return if absolute {
            "/".to_string()
        } else {
            ".".to_string()
        };
    }
    res
}

/// `os.path.realpath`: canonicalize when the path exists (symlinks
/// resolved), else lexically normalize (Python resolves symlinks in the
/// existing prefix; the port approximates with canonicalize-or-normpath —
/// noted for the parity reviewer).
fn py_realpath(path: &str) -> String {
    match std::fs::canonicalize(path) {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(_) => py_normpath(path),
    }
}

/// One glob component matcher: `*` (any run) and `?` (any single char).
/// `[...]` character classes are NOT supported (treated literally) — a
/// noted gap; config path patterns in the pinned tests use literals.
fn glob_match(p: &[char], t: &[char]) -> bool {
    match p.first() {
        None => t.is_empty(),
        Some(&'*') => (0..=t.len()).any(|i| glob_match(&p[1..], &t[i..])),
        Some(&'?') => !t.is_empty() && glob_match(&p[1..], &t[1..]),
        Some(&c) => !t.is_empty() && t[0] == c && glob_match(&p[1..], &t[1..]),
    }
}

/// `glob.glob(pattern)` for the resolution-relevant subset: a literal
/// pattern yields itself when it exists (else nothing); `*`/`?` components
/// walk the filesystem. Results are unsorted, like `os.listdir` order
/// upstream sees through `glob`.
fn glob_expand(pattern: &str) -> Vec<PathBuf> {
    if !pattern.contains(['*', '?']) {
        return if Path::new(pattern).exists() {
            vec![PathBuf::from(pattern)]
        } else {
            vec![]
        };
    }
    let absolute = pattern.starts_with('/');
    let mut cur: Vec<PathBuf> = vec![if absolute {
        PathBuf::from("/")
    } else {
        PathBuf::from("")
    }];
    for comp in pattern.split('/') {
        if comp.is_empty() {
            continue;
        }
        if !comp.contains(['*', '?']) {
            cur = cur
                .iter()
                .map(|base| base.join(comp))
                .filter(|p| p.exists())
                .collect();
            if cur.is_empty() {
                return vec![];
            }
            continue;
        }
        let pat: Vec<char> = comp.chars().collect();
        let mut next = Vec::new();
        for base in &cur {
            let Ok(rd) = std::fs::read_dir(base) else {
                continue;
            };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let chars: Vec<char> = name.chars().collect();
                if glob_match(&pat, &chars) {
                    next.push(base.join(&name));
                }
            }
        }
        cur = next;
        if cur.is_empty() {
            return vec![];
        }
    }
    cur
}

/// `checkconfig.expand_all`: shell builtins plus executable names found in
/// `path_env` directories. Missing directories produce a warning through
/// `on_missing_path` (upstream `log.error`), never a failure.
pub fn expand_all(path_env: &str, mut on_missing_path: impl FnMut(&str)) -> Vec<String> {
    let mut expanded: Vec<String> = SHELL_BUILTINS_FOR_ALL
        .iter()
        .map(|s| s.to_string())
        .collect();
    for directory in path_env.split(':') {
        // Upstream (checkconfig) does NOT skip empty entries: `exists("")`
        // is false, so an empty PATH segment warns like a missing dir.
        let path = Path::new(directory);
        if directory.is_empty() || !path.exists() {
            on_missing_path(directory);
            continue;
        }
        let Ok(rd) = std::fs::read_dir(path) else {
            on_missing_path(directory);
            continue;
        };
        for entry in rd.flatten() {
            // os.access(..., X_OK): executable mode bits for anyone.
            let executable = entry
                .metadata()
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false);
            if executable {
                expanded.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    expanded
}

// ---------------------------------------------------------------------------
// Merge engine (checkconfig.get_config_sub / minusplus semantics)
// ---------------------------------------------------------------------------

/// One merged config value. `List` holds the parsed effective list (upstream
/// stores `str(list)` and re-parses; the typed form is equivalent at the
/// final boundary). `Text` is the raw config text, parsed on demand.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfValue {
    List(Vec<String>),
    Text(String),
}

/// Ordered merged-config store (upstream `conf_raw` dict; insertion order
/// kept for deterministic iteration).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ConfRaw {
    entries: Vec<(String, ConfValue)>,
}

impl ConfRaw {
    fn get(&self, key: &str) -> Option<&ConfValue> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn contains(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    fn set(&mut self, key: &str, value: ConfValue) {
        match self.entries.iter_mut().find(|(k, _)| k == key) {
            Some((_, slot)) => *slot = value,
            None => self.entries.push((key.to_string(), value)),
        }
    }
}

/// `checkconfig.minusplus`: apply one `+`/`-` token to one list key.
fn minusplus(
    conf: &mut ConfRaw,
    warnings: &mut Warnings,
    key: &str,
    extra: &str,
) -> Result<(), ResolveError> {
    let mut current: Vec<String> = match conf.get(key) {
        Some(ConfValue::List(v)) => v.clone(),
        Some(ConfValue::Text(t)) => checked_list(parse_value(t, key)?, key)?,
        None => {
            if key == "path" {
                vec![String::new(), String::new()]
            } else {
                vec![]
            }
        }
    };
    // Upstream re-parses the stored list through parse_config_value at the
    // START of every +/- operation, and parse_config_value applies
    // `list(set(...))` dedup for DEDUP_LIST_KEYS — so the stored list is
    // always deduplicated before the +/- applies. Reproduce that here.
    if DEDUP_LIST_KEYS.contains(&key) {
        dedup_list_keys(&mut current);
    }
    if key == "path" {
        while current.len() < 2 {
            current.push(String::new());
        }
    }
    let sublist = checked_list(parse_value(&extra[1..], key)?, key)?;
    if extra.starts_with('+') {
        if key == "path" {
            for p in &sublist {
                current[0].push_str(&py_realpath(p));
                current[0].push_str("/|");
            }
        } else {
            current.extend(sublist);
        }
    } else if extra.starts_with('-') {
        if key == "path" {
            for p in &sublist {
                current[1].push_str(&py_realpath(p));
                current[1].push_str("/|");
            }
        } else {
            for item in &sublist {
                match current.iter().position(|x| x == item) {
                    Some(pos) => {
                        current.remove(pos);
                    }
                    None => warnings.push(format!("-['{}'] ignored in '{}' list.", item, key)),
                }
            }
        }
    }
    conf.set(key, ConfValue::List(current));
    Ok(())
}

/// Build the `path` value from a glob-expanded token/value (upstream's
/// `liste[0] += realpath + "/|"` loop with the `//` → `/` cleanup).
fn set_path_glob(conf: &mut ConfRaw, value: &str) -> Result<(), ResolveError> {
    let patterns = checked_list(parse_value(value, "path")?, "path")?;
    let mut allow = String::new();
    for pat in &patterns {
        for item in glob_expand(pat) {
            allow.push_str(&py_realpath(&item.to_string_lossy()));
            allow.push_str("/|");
        }
    }
    let allow = allow.replace("//", "/");
    conf.set("path", ConfValue::List(vec![allow, String::new()]));
    Ok(())
}

/// `allowed = all` expansion (fatal-error cases included).
fn set_all_expansion(
    conf: &mut ConfRaw,
    key: &str,
    path_env: &str,
    warnings: &mut Warnings,
) -> Result<(), ResolveError> {
    if key == "allowed_shell_escape" {
        return Err(err("'allowed_shell_escape' cannot be set to 'all'"));
    }
    if key != "allowed" {
        return Err(err(format!("'{}' cannot be set to 'all'", key)));
    }
    let expanded = expand_all(path_env, |directory| {
        warnings.push(format!("PATH entry \"{}\" does not exist", directory))
    });
    conf.set(key, ConfValue::List(expanded));
    Ok(())
}

/// Merge ONE `(key, value)` item of one section into `conf` — the body of
/// upstream `get_config_sub`'s per-item loop (the CLI-option layer upstream
/// prepends to every section is out of P5 scope; config files only).
fn merge_one(
    conf: &mut ConfRaw,
    warnings: &mut Warnings,
    key: &str,
    value: &str,
    path_env: &str,
) -> Result<(), ResolveError> {
    let split = split_merge_tokens(value);
    if split.len() > 1 && MERGE_LIST_KEYS.contains(&key) {
        for token in &split {
            if py_strip(token).is_empty() {
                continue;
            }
            if token.starts_with('-') || token.starts_with('+') {
                minusplus(conf, warnings, key, token)?;
                continue;
            }
            if is_all_literal(token) {
                set_all_expansion(conf, key, path_env, warnings)?;
                continue;
            }
            if key == "path" {
                set_path_glob(conf, token)?;
                continue;
            }
            // Set only when the token parses to a list; scalars are
            // silently ignored upstream (no update, no error).
            match parse_value(token, key)? {
                Parsed::List(_) => {
                    let list = checked_list(parse_value(token, key)?, key)?;
                    conf.set(key, ConfValue::List(list));
                }
                Parsed::Int(_) | Parsed::Str(_) | Parsed::Scalar => {}
            }
        }
        return Ok(());
    }
    if key == "allowed" && is_all_literal(&split[0]) {
        return set_all_expansion(conf, key, path_env, warnings);
    }
    if key == "allowed_shell_escape" && is_all_literal(&split[0]) {
        return Err(err("'allowed_shell_escape' cannot be set to 'all'"));
    }
    if key == "path" {
        return set_path_glob(conf, value);
    }
    conf.set(key, ConfValue::Text(value.to_string()));
    Ok(())
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Resolution inputs beyond the parsed config: who the session runs as and
/// which groups it belongs to (upstream `os.getgroups()` order — primary
/// group FIRST; resolution applies groups reversed so the primary group's
/// `[grp:<name>]` section wins, mirroring `checkconfig.get_config`).
#[derive(Debug, Clone)]
pub struct ResolveContext<'a> {
    /// Session username (upstream `getuser()` / `--user`).
    pub username: &'a str,
    /// Group names in `os.getgroups()` order (primary group first).
    pub groups: &'a [&'a str],
    /// `$PATH` for `all` expansion; defaults to the process `PATH`
    /// (upstream `os.environ["PATH"]`).
    pub path_env: Option<&'a str>,
}

/// The resolution result: the effective [`Policy`] plus the non-fatal
/// warnings the runtime logger would print (ignored `-` removals, missing
/// PATH entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub policy: Policy,
    pub warnings: Warnings,
}

/// Effective items of one section, `configparser.items(section)` order:
/// the section's own options first, then `[DEFAULT]`-bucket options the
/// section does not define (stdlib defaults merge).
fn effective_items<'a>(
    section: &'a super::parse::Section,
    defaults: &'a [super::parse::Item],
) -> Vec<(&'a str, String)> {
    let mut out: Vec<(&str, String)> = section
        .items()
        .iter()
        .map(|it| (it.key(), it.value()))
        .collect();
    for it in defaults {
        if section.get(it.key()).is_none() {
            out.push((it.key(), it.value()));
        }
    }
    out
}

/// Resolve the effective policy from a parsed config.
///
/// Section precedence (upstream `get_config`): `[default]` first, then each
/// `[grp:<name>]` section in REVERSE `groups` order (primary group applied
/// last, so it wins), then `[<username>]` last (user wins). `include_dir`
/// overlays are expressed by building the [`RawConfig`] with
/// `parse::parse_sources` (config file first, then the globbed include
/// files in order) — exactly the upstream `config.read([...])` sequence;
/// the glob itself is runtime I/O owned by the wiring card.
pub fn resolve(raw: &RawConfig, ctx: &ResolveContext) -> Result<Resolved, ResolveError> {
    let owned_path_env;
    let path_env = match ctx.path_env {
        Some(p) => p,
        None => {
            owned_path_env = std::env::var("PATH").unwrap_or_default();
            &owned_path_env
        }
    };

    let mut conf = ConfRaw::default();
    let mut warnings: Warnings = Vec::new();

    // Precedence chain: default -> groups (reversed) -> username.
    let mut chain: Vec<String> = vec!["default".to_string()];
    for group in ctx.groups.iter().rev() {
        chain.push(format!("grp:{group}"));
    }
    chain.push(ctx.username.to_string());

    for section_name in &chain {
        let Some(section) = raw.get_section(section_name) else {
            continue;
        };
        for (key, value) in effective_items(section, raw.defaults()) {
            merge_one(&mut conf, &mut warnings, key, &value, path_env)?;
        }
    }

    // variables.required_config: fatal when missing.
    for required in REQUIRED_CONFIG {
        if !conf.contains(required) {
            return Err(err(format!(
                "Missing parameter '{}' in [{}] or [default]",
                required, ctx.username
            )));
        }
    }

    // home_path: %u expansion, string schema, normpath (upstream
    // get_config_user); missing -> $HOME (policy.py fallback "/").
    let home_path = match conf.get("home_path") {
        Some(ConfValue::Text(t)) => {
            let expanded = t.replace("%u", ctx.username);
            let parsed = parse_value(&expanded, "home_path")?;
            py_normpath(&checked_str(parsed, "home_path")?)
        }
        // A list-valued home_path fails literal_eval to a list -> not a str.
        Some(ConfValue::List(_)) => return Err(err("'home_path' must be a string".to_string())),
        None => std::env::var("HOME").unwrap_or_else(|_| "/".to_string()),
    };

    // path ACL: allow half gets home_path appended (string concat upstream),
    // then both halves split into canonical entries (sec._split_path_acl_entries).
    let (allow_half, deny_half) = match conf.get("path") {
        Some(ConfValue::List(v)) => (
            v.first().cloned().unwrap_or_default(),
            v.get(1).cloned().unwrap_or_default(),
        ),
        Some(ConfValue::Text(t)) => {
            let list = checked_list(parse_value(t, "path")?, "path")?;
            (
                list.first().cloned().unwrap_or_default(),
                list.get(1).cloned().unwrap_or_default(),
            )
        }
        None => (String::new(), String::new()),
    };
    let mut allow_with_home = allow_half;
    allow_with_home.push_str(&home_path);
    let split_acl = |acl: &str| -> Vec<PathBuf> {
        acl.split('|')
            .map(py_strip)
            .filter(|token| !token.is_empty())
            .map(|token| PathBuf::from(py_realpath(token)))
            .collect()
    };
    let path = PathRules {
        allowed: split_acl(&allow_with_home),
        denied: split_acl(&deny_half),
        home_path: PathBuf::from(&home_path),
    };

    // List-typed policy keys (missing -> empty, upstream KeyError branch).
    let conf_list = |conf: &ConfRaw, key: &str| -> Result<Vec<String>, ResolveError> {
        match conf.get(key) {
            None => Ok(vec![]),
            Some(ConfValue::List(v)) => {
                if DEDUP_LIST_KEYS.contains(&key) {
                    let mut deduped: Vec<String> = Vec::new();
                    for item in v {
                        if !deduped.contains(item) {
                            deduped.push(item.clone());
                        }
                    }
                    Ok(deduped)
                } else {
                    Ok(v.clone())
                }
            }
            Some(ConfValue::Text(t)) => {
                if t.is_empty() {
                    // Upstream: conf[item] = "" then a TypeError on the
                    // list += builtins -> fatal "invalid value" log + exit.
                    Err(err(format!(
                        "invalid value in '{}'. Check the configuration file.",
                        key
                    )))
                } else {
                    checked_list(parse_value(t, key)?, key)
                }
            }
        }
    };

    let allowed = conf_list(&conf, "allowed")?;
    let forbidden = conf_list(&conf, "forbidden")?;
    let sudo_commands = conf_list(&conf, "sudo_commands")?;

    // containment limits: non-negative ints, missing -> 0 (unlimited).
    // Evaluated in RUNTIME_LIMIT_INT_KEYS order, so the first offending
    // key's error wins (upstream validate_runtime_config iterates in order).
    let limit_value = |key: &str| -> Result<u32, ResolveError> {
        match conf.get(key) {
            None => Ok(0),
            Some(ConfValue::Text(t)) => {
                let n = checked_int(parse_value(t, key)?, key)?;
                if n < 0 {
                    return Err(err(format!("'{}' must be a non-negative integer", key)));
                }
                u32::try_from(n).map_err(|_| err(format!("'{}' must be an integer", key)))
            }
            Some(ConfValue::List(_)) => Err(err(format!("'{}' must be an integer", key))),
        }
    };
    let limits = Limits {
        max_sessions_per_user: limit_value("max_sessions_per_user")?,
        max_background_jobs: limit_value("max_background_jobs")?,
        command_timeout: limit_value("command_timeout")?,
        max_processes: limit_value("max_processes")?,
    };

    Ok(Resolved {
        policy: Policy {
            allowed,
            // No command deny list exists in upstream 0.11.1 config.
            denied: vec![],
            forbidden,
            path,
            // No config-level regex rules exist in upstream 0.11.1.
            regex_rules: vec![],
            sudo_commands,
            limits,
        },
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::super::parse::{parse_config, parse_sources};
    use super::*;

    /// Deterministic context: empty PATH (only matters for `all` fixtures,
    /// which override `path_env`), no groups unless stated.
    fn ctx<'a>(username: &'a str, groups: &'a [&'a str]) -> ResolveContext<'a> {
        ResolveContext {
            username,
            groups,
            path_env: Some(""),
        }
    }

    fn resolve_text(text: &str, username: &str, groups: &[&str]) -> Result<Resolved, ResolveError> {
        let raw = parse_config("<conf>", text).expect("fixture must parse");
        resolve(&raw, &ctx(username, groups))
    }

    fn resolve_ok(text: &str, username: &str, groups: &[&str]) -> Policy {
        resolve_text(text, username, groups)
            .expect("resolve must succeed")
            .policy
    }

    fn resolve_err(text: &str, username: &str, groups: &[&str]) -> String {
        match resolve_text(text, username, groups) {
            Ok(_) => panic!("expected a fatal ResolveError, got Ok"),
            Err(e) => e.message().to_string(),
        }
    }

    /// A fresh temp directory for path fixtures (unique per test+run).
    /// Unique, unpredictable dir under the gitignored target dir (semgrep
    /// temp-dir rule): never a fixed name in the shared /tmp.
    fn temp_dir(name: &str) -> PathBuf {
        // Rooted at the system temp dir, NOT the process cwd: other test
        // modules chdir the process-wide cwd (builtins' cd tests, under
        // their CWD_LOCK, which does not serialise against this module),
        // and a cwd read here mid-chdir raced — the documented flake
        // (Q2: all_expansion_with_fixed_path; later path_appends_home_path).
        // /tmp is unique per test via the pid+nanos name below.
        let dir = std::env::temp_dir()
            .join("lshell-p5-test-tmp")
            .join(format!(
                "lshell-p5-{}-{}-{}",
                name,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0)
            ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // ------------------------------------------------------------------
    // F01 — pinned test/testfiles/test.conf [default], quoted verbatim
    // (upstream 0.11.1, tag eb1b1362).
    // ------------------------------------------------------------------
    #[test]
    fn pinned_default_fixture_resolves() {
        let text = "[default]\n\
allowed         : ['ls', 'echo','ll']\n\
forbidden       : [';', '&', '|','`','>','<', '$(', '${']\n\
warning_counter : 2\n\
aliases         : {'ll':'ls -l'}\n\
strict          : 0\n";
        let r = resolve_text(text, "alice", &[]).unwrap();
        assert_eq!(r.policy.allowed, vec!["ls", "echo", "ll"]);
        assert_eq!(
            r.policy.forbidden,
            vec![";", "&", "|", "`", ">", "<", "$(", "${"]
        );
        assert!(r.policy.sudo_commands.is_empty());
        assert_eq!(r.policy.limits, Limits::default());
        assert!(r.warnings.is_empty());
    }

    // ------------------------------------------------------------------
    // F02 — EX01 semantics (pinned test/test_policy.py
    // test_resolve_policy_precedence_and_overrides), runtime section
    // chain: user > group > default with +/- merges.
    // ------------------------------------------------------------------
    #[test]
    fn precedence_user_over_group_over_default() {
        let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[grp:ops]\n\
allowed : + ['cat']\n\
forbidden : + ['|']\n\
\n\
[alice]\n\
allowed : + ['echo ok'] - ['ls']\n";
        let r = resolve_text(text, "alice", &["ops"]).unwrap();
        // Original membership: {cat, echo ok} (its list ORDER is
        // process-nondeterministic — list(set(...)) dedup; the port keeps
        // stable first-occurrence order).
        assert_eq!(r.policy.allowed, vec!["cat", "echo ok"]);
        assert_eq!(r.policy.forbidden, vec![";", "|"]);
    }

    // ------------------------------------------------------------------
    // F03 — upstream test_58_allowed_plus_minus_list.
    // ------------------------------------------------------------------
    #[test]
    fn plus_minus_chain_test_58() {
        let text = "[default]\n\
allowed : ['ls'] + ['echo'] - ['echo']\n\
forbidden : [';']\n\
warning_counter : 2\n";
        assert_eq!(resolve_ok(text, "alice", &[]).allowed, vec!["ls"]);
    }

    // ------------------------------------------------------------------
    // F04 — upstream test_59a_forbidden_remove_one (remove ALL items).
    // ------------------------------------------------------------------
    #[test]
    fn forbidden_remove_all_test_59a() {
        let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [\";\"] - [\";\"]\n\
warning_counter : 2\n";
        assert!(resolve_ok(text, "alice", &[]).forbidden.is_empty());
    }

    // ------------------------------------------------------------------
    // F05 — upstream test_59c_forbidden_remove_one.
    // ------------------------------------------------------------------
    #[test]
    fn forbidden_remove_one_test_59c() {
        let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [\";\", \"|\", \"%\"] - [\";\"]\n\
warning_counter : 2\n";
        assert_eq!(resolve_ok(text, "alice", &[]).forbidden, vec!["|", "%"]);
    }

    // ------------------------------------------------------------------
    // F06 — upstream test_61_schema_rejects_non_list_allowed.
    // ------------------------------------------------------------------
    #[test]
    fn schema_rejects_non_list_allowed_test_61() {
        let text = "[default]\n\
allowed : 1\n\
forbidden : [';']\n\
warning_counter : 2\n";
        assert_eq!(resolve_err(text, "alice", &[]), "'allowed' must be a list");
    }

    // ------------------------------------------------------------------
    // F07 — upstream test_62_schema_rejects_non_string_allowed_entries.
    // ------------------------------------------------------------------
    #[test]
    fn schema_rejects_non_string_entries_test_62() {
        let text = "[default]\n\
allowed : ['echo', 1]\n\
forbidden : [';']\n\
warning_counter : 2\n";
        assert_eq!(
            resolve_err(text, "alice", &[]),
            "'allowed' list entries must be strings"
        );
    }

    // ------------------------------------------------------------------
    // F08 — EX08b semantics (pinned test/test_policy.py
    // test_resolve_policy_plus_minus_supported_for_all_list_merge_keys),
    // runtime chain ([user] section instead of the diagnostics-only
    // [user:<name>] alias).
    // ------------------------------------------------------------------
    #[test]
    fn merge_keys_ex08b() {
        let text = "[default]\n\
allowed : ['basecmd']\n\
allowed_shell_escape : ['ase_base']\n\
allowed_file_extensions : ['.log']\n\
forbidden : [';']\n\
overssh : ['scp', 'rsync']\n\
path : ['/']\n\
warning_counter : 2\n\
home_path : /tmp/p5-ex08b-home\n\
\n\
[bleh]\n\
allowed : + ['pluscmd'] - ['basecmd']\n\
forbidden : + ['#'] - [';']\n\
path : - ['/var', '/etc'] + ['/var/log']\n";
        let p = resolve_ok(text, "bleh", &[]);
        // conf_raw-level membership (the original's conf_raw strings).
        assert_eq!(p.allowed, vec!["pluscmd"]);
        assert_eq!(p.forbidden, vec!["#"]);
        // path: allow half "/|" + "/var/log/|" + home; deny "/var/|/etc/|".
        assert_eq!(
            p.path.allowed,
            vec![
                PathBuf::from("/"),
                PathBuf::from("/var/log"),
                PathBuf::from("/tmp/p5-ex08b-home"),
            ]
        );
        assert_eq!(
            p.path.denied,
            vec![PathBuf::from("/var"), PathBuf::from("/etc")]
        );
    }

    // ------------------------------------------------------------------
    // F10 — containment limits: valid, negative, non-integer.
    // ------------------------------------------------------------------
    #[test]
    fn limits_resolution() {
        let base = "allowed : ['ls']\nforbidden : [';']\nwarning_counter : 2\n";
        let text = format!("[default]\n{base}max_sessions_per_user : 10\ncommand_timeout : 30\n");
        let p = resolve_ok(&text, "alice", &[]);
        assert_eq!(p.limits.max_sessions_per_user, 10);
        assert_eq!(p.limits.command_timeout, 30);
        assert_eq!(p.limits.max_background_jobs, 0);
        assert_eq!(p.limits.max_processes, 0);

        let text = format!("[default]\n{base}max_processes : -1\n");
        assert_eq!(
            resolve_err(&text, "alice", &[]),
            "'max_processes' must be a non-negative integer"
        );

        let text = format!("[default]\n{base}command_timeout : 30.5\n");
        assert_eq!(
            resolve_err(&text, "alice", &[]),
            "'command_timeout' must be an integer"
        );
    }

    // ------------------------------------------------------------------
    // F11 — home_path %u expansion + normpath (// preserved, trailing
    // slash dropped, . resolved) — upstream get_config_user +
    // os.path.normpath semantics.
    // ------------------------------------------------------------------
    #[test]
    fn home_path_percent_u_normpath() {
        let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n\
home_path : //home/%u/./x/\n";
        let p = resolve_ok(text, "alice", &[]);
        assert_eq!(p.path.home_path, PathBuf::from("//home/alice/x"));
        // path missing -> allow half is just home_path.
        assert_eq!(p.path.allowed, vec![PathBuf::from("//home/alice/x")]);
        assert!(p.path.denied.is_empty());
    }

    // ------------------------------------------------------------------
    // F12 — path allow half gets home_path appended (string concat),
    // then both halves split into canonical entries.
    // ------------------------------------------------------------------
    #[test]
    fn path_appends_home_path() {
        let dir = temp_dir("path-home");
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let home = dir.join("home");
        let text = format!(
            "[default]\n\
allowed : ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n\
home_path : {}\n\
path : ['{}']\n",
            home.display(),
            bin.display()
        );
        let p = resolve_ok(&text, "alice", &[]);
        let real_bin = std::fs::canonicalize(&bin).unwrap();
        assert_eq!(p.path.home_path, home);
        assert_eq!(p.path.allowed, vec![real_bin, home]);
        assert!(p.path.denied.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------------
    // F13 — group precedence: groups in os.getgroups() order (primary
    // FIRST); reversed application makes the primary group's section win.
    // ------------------------------------------------------------------
    #[test]
    fn group_primary_group_wins() {
        let text = "[grp:ops]\n\
allowed : ['ops-cmd']\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[grp:dev]\n\
allowed : ['dev-cmd']\n";
        // ops is primary (first in getgroups order) -> ops wins.
        assert_eq!(
            resolve_ok(text, "alice", &["ops", "dev"]).allowed,
            vec!["ops-cmd"]
        );
        // dev listed first -> dev is primary -> dev wins.
        assert_eq!(
            resolve_ok(text, "alice", &["dev", "ops"]).allowed,
            vec!["dev-cmd"]
        );
    }

    // ------------------------------------------------------------------
    // F14 — [DEFAULT] bucket merges into every section (configparser
    // items() semantics: section options first, then defaults).
    // ------------------------------------------------------------------
    #[test]
    fn defaults_bucket_merges() {
        let text = "[DEFAULT]\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[alice]\n\
allowed : ['ls']\n";
        let p = resolve_ok(text, "alice", &[]);
        assert_eq!(p.forbidden, vec![";"]);
        assert_eq!(p.allowed, vec!["ls"]);
    }

    // ------------------------------------------------------------------
    // Required parameters (variables.required_config): fatal when missing.
    // ------------------------------------------------------------------
    #[test]
    fn missing_required_parameter() {
        let text = "[default]\n\
allowed : ['ls']\n\
warning_counter : 2\n";
        assert_eq!(
            resolve_err(text, "alice", &[]),
            "Missing parameter 'forbidden' in [alice] or [default]"
        );
    }

    // ------------------------------------------------------------------
    // Empty list value: upstream sets conf[item] = "" then dies with a
    // TypeError on the list += builtins -> fatal "invalid value" log.
    // ------------------------------------------------------------------
    #[test]
    fn empty_allowed_value_fatal() {
        let text = "[default]\n\
allowed :\n\
forbidden : [';']\n\
warning_counter : 2\n";
        assert_eq!(
            resolve_err(text, "alice", &[]),
            "invalid value in 'allowed'. Check the configuration file."
        );
    }

    // ------------------------------------------------------------------
    // No panics on malformed resolved values (input-validation practice).
    // ------------------------------------------------------------------
    #[test]
    fn no_panics_on_malformed_values() {
        let cases = [
            (
                "allowed : ['a'",
                "Incomplete allowed field in configuration file",
            ),
            (
                "forbidden : 'x",
                "Incomplete forbidden field in configuration file",
            ),
            ("path : 5", "'path' must be a list"),
            ("home_path : 5", "'home_path' must be a string"),
            (
                "max_processes : abc",
                "Invalid value for 'max_processes' in configuration file",
            ),
            (
                "allowed : + ['a'",
                "Incomplete allowed field in configuration file",
            ),
        ];
        for (line, expected) in cases {
            let text = format!(
                "[default]\nallowed : ['ls']\nforbidden : [';']\nwarning_counter : 2\n\n[alice]\n{line}\n"
            );
            assert_eq!(resolve_err(&text, "alice", &[]), expected, "line: {line}");
        }
    }

    // ------------------------------------------------------------------
    // all-expansion (checkconfig.expand_all): builtins + executables from
    // PATH; missing PATH entries warn (never fatal).
    // ------------------------------------------------------------------
    #[test]
    fn all_expansion_with_fixed_path() {
        let dir = temp_dir("all");
        let exe = dir.join("p5cmd");
        std::fs::write(&exe, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(dir.join("p5noexec"), b"data").unwrap();
        let missing = dir.join("nonexistent-dir");
        let path_env = format!("{}:{}", dir.display(), missing.display());

        // expand_all directly: builtins first, then X_OK entries only.
        let mut warnings = Vec::new();
        let expanded = expand_all(&path_env, |d| {
            warnings.push(format!("PATH entry \"{}\" does not exist", d))
        });
        assert_eq!(
            expanded
                .iter()
                .take(22)
                .map(|s| s.as_str())
                .collect::<Vec<_>>(),
            SHELL_BUILTINS_FOR_ALL.to_vec()
        );
        assert!(expanded.contains(&"p5cmd".to_string()));
        assert!(!expanded.contains(&"p5noexec".to_string()));
        assert_eq!(
            warnings,
            vec![format!(
                "PATH entry \"{}\" does not exist",
                missing.display()
            )]
        );

        // resolve-level: allowed : all in [default].
        let text = "[default]\nallowed : all\nforbidden : [';']\nwarning_counter : 2\n";
        let raw = parse_config("<conf>", text).unwrap();
        let c = ResolveContext {
            username: "alice",
            groups: &[],
            path_env: Some(&path_env),
        };
        let r = resolve(&raw, &c).unwrap();
        let builtins: Vec<String> = SHELL_BUILTINS_FOR_ALL
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(r.policy.allowed.starts_with(&builtins));
        assert!(r.policy.allowed.contains(&"p5cmd".to_string()));
        assert!(!r.policy.allowed.contains(&"p5noexec".to_string()));
        assert_eq!(
            r.warnings,
            vec![format!(
                "PATH entry \"{}\" does not exist",
                missing.display()
            )]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------------
    // include_dir overlays: the include files are parsed INTO the same
    // RawConfig via parse_sources (upstream config.read([main, *includes])),
    // then the normal precedence chain applies.
    // ------------------------------------------------------------------
    #[test]
    fn include_dir_overlay_via_parse_sources() {
        let main_text = "[global]\nlogpath : /tmp\nloglevel : 0\n\n\
[default]\nallowed : ['ls']\nforbidden : [';']\nwarning_counter : 2\n";
        let include_text = "[grp:ops]\nallowed : + ['cat']\n\n\
[alice]\nallowed : + ['echo ok'] - ['ls']\n";
        let raw = parse_sources(&[
            ("<conf>", main_text),
            ("lshell.d/conf.10-group", include_text),
        ])
        .unwrap();
        let r = resolve(&raw, &ctx("alice", &["ops"])).unwrap();
        assert_eq!(r.policy.allowed, vec!["cat", "echo ok"]);
        assert_eq!(r.policy.forbidden, vec![";"]);
    }

    // ------------------------------------------------------------------
    // Parse errors from P2 propagate unchanged (no panic, message kept).
    // ------------------------------------------------------------------
    #[test]
    fn parse_errors_propagate() {
        let err = parse_config("<conf>", "no section here\n").unwrap_err();
        assert!(err.message().contains("File contains no section headers"));
        // A config whose [global] lacks everything still resolves as long
        // as required keys exist somewhere in the chain.
        let raw = parse_config(
            "<conf>",
            "[default]\nallowed : ['ls']\nforbidden : []\nwarning_counter : 0\n",
        )
        .unwrap();
        let r = resolve(&raw, &ctx("alice", &[])).unwrap();
        assert!(r.policy.forbidden.is_empty());
    }

    // ------------------------------------------------------------------
    // Throughput bench (P5 benchmark gate): resolve() over the EX01
    // precedence fixture, 10k iterations. Run with:
    //   cargo test --lib --release -- --ignored benchmark
    // Python-side counterpart in the parity report (/tmp/p5-parity).
    // ------------------------------------------------------------------
    #[test]
    #[ignore]
    fn benchmark_resolve_throughput() {
        let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[grp:ops]\n\
allowed : + ['cat']\n\
forbidden : + ['|']\n\
\n\
[alice]\n\
allowed : + ['echo ok'] - ['ls']\n";
        let raw = parse_config("<conf>", text).unwrap();
        let c = ctx("alice", &["ops"]);
        let start = std::time::Instant::now();
        let mut acc = 0usize;
        for _ in 0..10_000 {
            let r = resolve(&raw, &c).unwrap();
            acc += r.policy.allowed.len();
        }
        let elapsed = start.elapsed();
        eprintln!(
            "BENCH resolve() x10000: {:?} total, {:?}/op (acc={})",
            elapsed,
            elapsed / 10_000,
            acc
        );
        assert!(acc > 0);
    }
}
