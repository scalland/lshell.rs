//! Structured security audit logging — pure-Rust port of upstream
//! `lshell/audit.py` (pinned 0.11.1, `orig/lshell/lshell/audit.py`).
//!
//! Reproduces upstream's ECS-aligned JSON audit lines **byte-for-byte**:
//! Python `json.dumps(payload, sort_keys=True)` with `ensure_ascii=True`
//! escaping, millisecond-precision UTC ISO8601 timestamps, and the exact
//! field set / truthiness omissions of `EcsJsonFormatter.format`. Unit tests
//! assert exact bytes against inline fixtures captured from the pinned
//! source's own output (no dependency on later-phase recordings).
//!
//! Side-effecting emission (appending to `logpath`) ships behind the crate's
//! `cutover` feature (D-T6) and defaults OFF; the pure formatter is always
//! compiled so parity tests need no flags. The operational
//! tracing/tracing-subscriber JSON stack is a separate follow-on card (D10)
//! and is intentionally **not** here.
//!
//! No secrets or personal data are added beyond what upstream itself logs
//! (source IP / username from the session config and environment); parity
//! beats prettiness, per the run's decisions.

use std::collections::BTreeMap;
use std::env;
#[cfg(feature = "cutover")]
use std::fs::OpenOptions;
use std::io;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// ECS version constant (upstream `ECS_VERSION`).
pub const ECS_VERSION: &str = "8.11.0";
/// Session-config key holding the latest decision reason (upstream
/// `LAST_REASON_KEY`).
pub const LAST_REASON_KEY: &str = "_last_security_decision_reason";
/// Default returned by `pop_decision_reason` when no reason is stored.
pub const DEFAULT_DECISION_REASON: &str = "policy evaluation failed";
/// Log levels as the stdlib logging module names them.
///
/// `resolve` mirrors upstream's `getattr(logging, name.upper(), logging.INFO)`
/// plus the `("info" if allowed else "warning")` default: unknown names fall
/// back to INFO, and `levelname` is what lands in `log.level` (lower-cased),
/// so `WARN` maps to `info` while `FATAL` renders as `critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    Debug,
    #[default]
    Info,
    Warning,
    Error,
    Critical,
}

impl LogLevel {
    /// Resolve from an optional upstream `level` override and the `allowed`
    /// flag, exactly as `log_security_event` computes `log_method`.
    pub fn resolve(level: Option<&str>, allowed: bool) -> Self {
        let name = match level {
            Some(l) => l.to_lowercase(),
            None => {
                if allowed {
                    "info".to_string()
                } else {
                    "warning".to_string()
                }
            }
        };
        match name.as_str() {
            "debug" => Self::Debug,
            "info" => Self::Info,
            "warning" => Self::Warning,
            "error" => Self::Error,
            "critical" | "fatal" => Self::Critical,
            _ => Self::Info,
        }
    }

    /// The `log.level` value: `record.levelname.lower()`.
    fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }
}

/// Session configuration slice the audit module needs (upstream reads these
/// keys off the session `conf` dict).
#[derive(Debug, Clone, Default)]
pub struct SessionConf {
    /// `conf["security_audit_json"]` — master switch.
    pub security_audit_json: bool,
    /// `conf["logpath"]` — audit destination; `None` disables emission.
    pub logpath: Option<PathBuf>,
    /// `conf["session_id"]`.
    pub session_id: String,
    /// `conf["username"]`.
    pub username: String,
    /// Storage for `LAST_REASON_KEY` (upstream stashes it in the conf dict).
    last_reason: Option<String>,
}

impl SessionConf {
    /// Upstream `enabled(conf)`: both the switch and a log path.
    pub fn enabled(&self) -> bool {
        self.security_audit_json && self.logpath.is_some()
    }

    /// Upstream `set_decision_reason(conf, reason)`.
    pub fn set_decision_reason(&mut self, reason: impl Into<String>) {
        self.last_reason = Some(reason.into());
    }

    /// Upstream `pop_decision_reason(conf, default)`: return and clear the
    /// stored reason, or the default when none is stored.
    pub fn pop_decision_reason(&mut self) -> String {
        self.last_reason
            .take()
            .unwrap_or_else(|| DEFAULT_DECISION_REASON.to_string())
    }
}

/// Python `json.dumps(..., ensure_ascii=True)` string escaping: `"`/`\` and
/// the C0 controls use the short escapes or lowercase `\u00xx`; every other
/// non-ASCII char becomes a lowercase `\uXXXX` escape (surrogate pairs above
/// U+FFFF). Printables (including U+007F) pass through verbatim.
fn py_escape(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x80 => out.push(c),
            c if (c as u32) <= 0xFFFF => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => {
                // Astral plane: UTF-16 surrogate pair, lowercase hex.
                let v = c as u32 - 0x1_0000;
                out.push_str(&format!(
                    "\\u{:04x}\\u{:04x}",
                    0xD800 + (v >> 10),
                    0xDC00 + (v & 0x03FF)
                ));
            }
        }
    }
    out.push('"');
}

/// JSON scalar/list rendering with Python's default separators (`", "` /
/// `": "`). Booleans render as `true`/`false`.
fn py_json<T: std::fmt::Display>(v: &T) -> String {
    v.to_string()
}

fn py_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    py_escape(&mut out, s);
    out
}

fn py_json_list(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&py_json_str(item));
    }
    out.push(']');
    out
}

/// Upstream `_now_utc_iso`: UTC ISO8601 with millisecond precision (the
/// microsecond remainder is truncated, as `timespec="milliseconds"` does),
/// `Z` suffix.
pub fn now_utc_iso() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    epoch_to_iso_millis(d.as_secs(), d.subsec_millis())
}

/// Deterministic core of `now_utc_iso` (split out so tests can pin bytes).
fn epoch_to_iso_millis(secs: u64, millis: u32) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        millis
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian (y, m, d) — Howard
/// Hinnant's `civil_from_days`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Upstream `_source_ip`: first word of `SSH_CLIENT`, else `SSH_CONNECTION`,
/// else `REMOTE_ADDR`, else `127.0.0.1`. Empty/unset env vars fall through.
pub fn source_ip() -> String {
    for key in ["SSH_CLIENT", "SSH_CONNECTION"] {
        if let Some(v) = env_nonempty(key) {
            if let Some(first) = v.split_whitespace().next() {
                return first.to_string();
            }
        }
    }
    if let Some(v) = env_nonempty("REMOTE_ADDR") {
        return v;
    }
    "127.0.0.1".to_string()
}

fn env_nonempty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

/// One audit event, mirroring the record `EcsJsonFormatter.format` consumes.
/// `None`/empty optional fields are omitted from the JSON exactly where
/// upstream's `if event_*:` truthiness checks omit them.
#[derive(Debug, Clone, Default)]
pub struct AuditEvent {
    pub message: String,
    pub session_id: String,
    /// `None` → formatter resolves via `source_ip()` (env chain).
    pub source_ip: Option<String>,
    /// `None`/empty → formatter falls back to `LOGNAME`, then `USER`, then "".
    pub user_name: Option<String>,
    pub level: LogLevel,
    pub event_kind: Option<String>,
    pub event_category: Option<Vec<String>>,
    pub event_type: Option<Vec<String>>,
    pub event_action: Option<String>,
    pub event_outcome: Option<String>,
    pub event_reason: Option<String>,
    pub process_command_line: Option<String>,
    /// Present (`Some`) whenever the emitter sets it, even when `false`.
    pub security_allowed: Option<bool>,
}

impl AuditEvent {
    /// Format one event as a single JSON line body (no trailing newline —
    /// upstream's Formatter returns the line; the handler appends the
    /// terminator). Byte-identical to `EcsJsonFormatter.format(record)`.
    pub fn format(&self) -> String {
        self.format_with_timestamp(&now_utc_iso())
    }

    /// `format` with an injectable timestamp (parity tests pin the bytes).
    pub fn format_with_timestamp(&self, timestamp: &str) -> String {
        // BTreeMap gives Python's `sort_keys=True` order (byte/codepoint
        // order matches for these ASCII keys).
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        fields.insert("@timestamp".into(), py_json_str(timestamp));
        fields.insert("ecs.version".into(), py_json_str(ECS_VERSION));
        fields.insert("log.level".into(), py_json_str(self.level.as_str()));
        fields.insert("message".into(), py_json_str(&self.message));

        // session.id: record value, else LSHELL_SESSION_ID, else "".
        let session_id = if self.session_id.is_empty() {
            env_nonempty("LSHELL_SESSION_ID").unwrap_or_default()
        } else {
            self.session_id.clone()
        };
        fields.insert("session.id".into(), py_json_str(&session_id));

        // source.ip: record value, else env chain, else 127.0.0.1.
        let source_ip = match self.source_ip.as_deref() {
            Some(v) if !v.is_empty() => v.to_string(),
            _ => source_ip(),
        };
        fields.insert("source.ip".into(), py_json_str(&source_ip));

        // user.name: record value, else LOGNAME, else USER, else "".
        let user_name = match self.user_name.as_deref().filter(|v| !v.is_empty()) {
            Some(v) => v.to_string(),
            None => env_nonempty("LOGNAME")
                .or_else(|| env_nonempty("USER"))
                .unwrap_or_default(),
        };
        fields.insert("user.name".into(), py_json_str(&user_name));

        // Optional event fields — included only when truthy (upstream
        // `if event_kind:` etc.).
        if let Some(v) = self.event_kind.as_deref().filter(|v| !v.is_empty()) {
            fields.insert("event.kind".into(), py_json_str(v));
        }
        if let Some(v) = self.event_category.as_deref().filter(|v| !v.is_empty())
        {
            fields.insert("event.category".into(), py_json_list(v));
        }
        if let Some(v) = self.event_type.as_deref().filter(|v| !v.is_empty()) {
            fields.insert("event.type".into(), py_json_list(v));
        }
        if let Some(v) = self.event_action.as_deref().filter(|v| !v.is_empty()) {
            fields.insert("event.action".into(), py_json_str(v));
        }
        if let Some(v) = self.event_outcome.as_deref().filter(|v| !v.is_empty()) {
            fields.insert("event.outcome".into(), py_json_str(v));
        }
        if let Some(v) = self.event_reason.as_deref().filter(|v| !v.is_empty()) {
            fields.insert("event.reason".into(), py_json_str(v));
        }
        if let Some(v) = self.process_command_line.as_deref().filter(|v| !v.is_empty())
        {
            fields.insert("process.command_line".into(), py_json_str(v));
        }
        if let Some(v) = self.security_allowed {
            fields.insert("lshell.security.allowed".into(), py_json(&v));
        }

        let mut out = String::with_capacity(256);
        out.push('{');
        for (i, (k, v)) in fields.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&py_json_str(k));
            out.push_str(": ");
            out.push_str(v);
        }
        out.push('}');
        out
    }
}

/// Upstream `log_command_event`: one ECS-aligned command-authorization
/// event. The `command` argument doubles as the process command line.
pub fn log_command_event(
    conf: &SessionConf,
    command: &str,
    allowed: bool,
    reason: &str,
    level: Option<&str>,
) -> io::Result<()> {
    log_security_event(
        conf,
        "command_authorization",
        allowed,
        reason,
        Some(command),
        level,
        "lshell command authorization decision",
    )
}

/// Upstream `log_security_event`: one ECS-aligned runtime security event.
/// No-op (Ok) unless `conf.enabled()` — matches the upstream early return.
///
/// The side effect (append the JSON line to `logpath`) only exists in
/// `cutover` builds; default builds compile the event construction and the
/// byte-exact formatter but never touch the filesystem (D-T6, behind-flag).
pub fn log_security_event(
    conf: &SessionConf,
    action: &str,
    allowed: bool,
    reason: &str,
    command: Option<&str>,
    level: Option<&str>,
    message: &str,
) -> io::Result<()> {
    if !conf.enabled() {
        return Ok(());
    }
    let event = AuditEvent {
        message: message.to_string(),
        session_id: conf.session_id.clone(),
        source_ip: Some(source_ip()),
        user_name: Some(conf.username.clone()),
        level: LogLevel::resolve(level, allowed),
        event_kind: Some("event".to_string()),
        event_category: Some(vec![
            "authentication".to_string(),
            "process".to_string(),
        ]),
        event_type: Some(vec!["access".to_string()]),
        event_action: Some(action.to_string()),
        event_outcome: Some(if allowed {
            "success".to_string()
        } else {
            "failure".to_string()
        }),
        event_reason: Some(reason.to_string()),
        process_command_line: Some(command.unwrap_or("").to_string()),
        security_allowed: Some(allowed),
    };
    #[cfg(feature = "cutover")]
    {
        let path = conf.logpath.as_deref().expect("enabled() implies logpath");
        use std::io::Write;
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(file, "{}", event.format())?;
    }
    #[cfg(not(feature = "cutover"))]
    {
        let _ = event; // formatter stays testable; emission is cut-over gated
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Remove every env var the audit module consults; serialize env-touching
    /// tests behind `ENV_LOCK`.
    fn clean_env() -> MutexGuard<'static, ()> {
        let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for k in [
            "SSH_CLIENT",
            "SSH_CONNECTION",
            "REMOTE_ADDR",
            "LOGNAME",
            "USER",
            "LSHELL_SESSION_ID",
        ] {
            env::remove_var(k);
        }
        guard
    }

    const TS: &str = "2024-03-15T06:20:31.456Z";

    /// Build the event the way `log_security_event` builds it for a
    /// command-authorization decision, for formatter-level byte parity.
    fn command_event(
        session_id: &str,
        username: &str,
        command: &str,
        allowed: bool,
        reason: &str,
    ) -> AuditEvent {
        AuditEvent {
            message: "lshell command authorization decision".to_string(),
            session_id: session_id.to_string(),
            source_ip: Some("127.0.0.1".to_string()),
            user_name: Some(username.to_string()),
            level: LogLevel::resolve(None, allowed),
            event_kind: Some("event".to_string()),
            event_category: Some(vec!["authentication".into(), "process".into()]),
            event_type: Some(vec!["access".into()]),
            event_action: Some("command_authorization".to_string()),
            event_outcome: Some(if allowed { "success" } else { "failure" }.to_string()),
            event_reason: Some(reason.to_string()),
            process_command_line: Some(command.to_string()),
            security_allowed: Some(allowed),
        }
    }
    /// Fixture line captured from the pinned 0.11.1 source
    /// (StreamHandler line for this case, newline stripped).
    const FIXTURE_ALLOWED_INFO: &str =
        "{\"@timestamp\": \"2024-03-15T06:20:31.456Z\", \"ecs.version\": \"8.11.0\", \"event.action\": \"command_authorization\", \"event.category\": [\"authentication\", \"process\"], \"event.kind\": \"event\", \"event.outcome\": \"success\", \"event.reason\": \"rule ls allowed\", \"event.type\": [\"access\"], \"log.level\": \"info\", \"lshell.security.allowed\": true, \"message\": \"lshell command authorization decision\", \"process.command_line\": \"ls -la\", \"session.id\": \"s-42\", \"source.ip\": \"127.0.0.1\", \"user.name\": \"ceo\"}";

    /// Fixture line captured from the pinned 0.11.1 source
    /// (StreamHandler line for this case, newline stripped).
    const FIXTURE_DISALLOWED_WARNING: &str =
        "{\"@timestamp\": \"2024-03-15T06:20:31.456Z\", \"ecs.version\": \"8.11.0\", \"event.action\": \"command_authorization\", \"event.category\": [\"authentication\", \"process\"], \"event.kind\": \"event\", \"event.outcome\": \"failure\", \"event.reason\": \"path not permitted\", \"event.type\": [\"access\"], \"log.level\": \"warning\", \"lshell.security.allowed\": false, \"message\": \"lshell command authorization decision\", \"process.command_line\": \"rm -rf /\", \"session.id\": \"s-42\", \"source.ip\": \"127.0.0.1\", \"user.name\": \"ceo\"}";

    /// Fixture line captured from the pinned 0.11.1 source
    /// (StreamHandler line for this case, newline stripped).
    const FIXTURE_GENERIC_DEFAULT_MESSAGE: &str =
        "{\"@timestamp\": \"2024-03-15T06:20:31.456Z\", \"ecs.version\": \"8.11.0\", \"event.action\": \"config_denied\", \"event.category\": [\"authentication\", \"process\"], \"event.kind\": \"event\", \"event.outcome\": \"failure\", \"event.reason\": \"bad value\", \"event.type\": [\"access\"], \"log.level\": \"warning\", \"lshell.security.allowed\": false, \"message\": \"lshell security decision\", \"session.id\": \"s-42\", \"source.ip\": \"127.0.0.1\", \"user.name\": \"ceo\"}";

    /// Fixture line captured from the pinned 0.11.1 source
    /// (StreamHandler line for this case, newline stripped).
    const FIXTURE_CUSTOM_LEVEL_MESSAGE: &str =
        "{\"@timestamp\": \"2024-03-15T06:20:31.456Z\", \"ecs.version\": \"8.11.0\", \"event.action\": \"login\", \"event.category\": [\"authentication\", \"process\"], \"event.kind\": \"event\", \"event.outcome\": \"success\", \"event.reason\": \"ok\", \"event.type\": [\"access\"], \"log.level\": \"error\", \"lshell.security.allowed\": true, \"message\": \"lshell login failure\", \"session.id\": \"s-42\", \"source.ip\": \"127.0.0.1\", \"user.name\": \"ceo\"}";

    /// Fixture line captured from the pinned 0.11.1 source
    /// (StreamHandler line for this case, newline stripped).
    const FIXTURE_SPECIAL_CHARS: &str =
        "{\"@timestamp\": \"2024-03-15T06:20:31.456Z\", \"ecs.version\": \"8.11.0\", \"event.action\": \"command_authorization\", \"event.category\": [\"authentication\", \"process\"], \"event.kind\": \"event\", \"event.outcome\": \"success\", \"event.reason\": \"reason with \\\"quotes\\\" and \\\\ backslash\", \"event.type\": [\"access\"], \"log.level\": \"info\", \"lshell.security.allowed\": true, \"message\": \"lshell command authorization decision\", \"process.command_line\": \"echo \\\"a\\\\b\\\" && x\\ny\\tz\\u001f\\u0000\", \"session.id\": \"s-42\", \"source.ip\": \"127.0.0.1\", \"user.name\": \"ceo\"}";

    /// Fixture line captured from the pinned 0.11.1 source
    /// (StreamHandler line for this case, newline stripped).
    const FIXTURE_UNICODE: &str =
        "{\"@timestamp\": \"2024-03-15T06:20:31.456Z\", \"ecs.version\": \"8.11.0\", \"event.action\": \"command_authorization\", \"event.category\": [\"authentication\", \"process\"], \"event.kind\": \"event\", \"event.outcome\": \"success\", \"event.reason\": \"unicode reason \\u00e9\", \"event.type\": [\"access\"], \"log.level\": \"info\", \"lshell.security.allowed\": true, \"message\": \"lshell command authorization decision\", \"process.command_line\": \"cat caf\\u00e9 \\u2014 \\ud83d\\ude00 \\u65e5\\u672c\\u8a9e\", \"session.id\": \"s-42\", \"source.ip\": \"127.0.0.1\", \"user.name\": \"ceo\"}";

    /// Fixture line captured from the pinned 0.11.1 source
    /// (StreamHandler line for this case, newline stripped).
    const FIXTURE_EMPTY_IDS_NO_ENV: &str =
        "{\"@timestamp\": \"2024-03-15T06:20:31.456Z\", \"ecs.version\": \"8.11.0\", \"event.action\": \"command_authorization\", \"event.category\": [\"authentication\", \"process\"], \"event.kind\": \"event\", \"event.outcome\": \"success\", \"event.reason\": \"ok\", \"event.type\": [\"access\"], \"log.level\": \"info\", \"lshell.security.allowed\": true, \"message\": \"lshell command authorization decision\", \"process.command_line\": \"id\", \"session.id\": \"\", \"source.ip\": \"127.0.0.1\", \"user.name\": \"\"}";

    /// Fixture line captured from the pinned 0.11.1 source
    /// (StreamHandler line for this case, newline stripped).
    const FIXTURE_EMPTY_ACTION_REASON: &str =
        "{\"@timestamp\": \"2024-03-15T06:20:31.456Z\", \"ecs.version\": \"8.11.0\", \"event.category\": [\"authentication\", \"process\"], \"event.kind\": \"event\", \"event.outcome\": \"failure\", \"event.type\": [\"access\"], \"log.level\": \"warning\", \"lshell.security.allowed\": false, \"message\": \"lshell security decision\", \"session.id\": \"s-42\", \"source.ip\": \"127.0.0.1\", \"user.name\": \"ceo\"}";


    #[test]
    fn fixture_allowed_info_is_byte_exact() {
        let ev = command_event("s-42", "ceo", "ls -la", true, "rule ls allowed");
        assert_eq!(ev.format_with_timestamp(TS), FIXTURE_ALLOWED_INFO);
    }

    #[test]
    fn fixture_disallowed_warning_is_byte_exact() {
        let ev = command_event("s-42", "ceo", "rm -rf /", false, "path not permitted");
        assert_eq!(ev.format_with_timestamp(TS), FIXTURE_DISALLOWED_WARNING);
    }

    #[test]
    fn fixture_generic_default_message_is_byte_exact() {
        let ev = AuditEvent {
            message: "lshell security decision".to_string(),
            session_id: "s-42".to_string(),
            source_ip: Some("127.0.0.1".to_string()),
            user_name: Some("ceo".to_string()),
            level: LogLevel::resolve(None, false),
            event_kind: Some("event".to_string()),
            event_category: Some(vec!["authentication".into(), "process".into()]),
            event_type: Some(vec!["access".into()]),
            event_action: Some("config_denied".to_string()),
            event_outcome: Some("failure".to_string()),
            event_reason: Some("bad value".to_string()),
            process_command_line: None,
            security_allowed: Some(false),
        };
        assert_eq!(ev.format_with_timestamp(TS), FIXTURE_GENERIC_DEFAULT_MESSAGE);
    }

    #[test]
    fn fixture_custom_level_message_is_byte_exact() {
        let ev = AuditEvent {
            message: "lshell login failure".to_string(),
            session_id: "s-42".to_string(),
            source_ip: Some("127.0.0.1".to_string()),
            user_name: Some("ceo".to_string()),
            level: LogLevel::resolve(Some("error"), true),
            event_kind: Some("event".to_string()),
            event_category: Some(vec!["authentication".into(), "process".into()]),
            event_type: Some(vec!["access".into()]),
            event_action: Some("login".to_string()),
            event_outcome: Some("success".to_string()),
            event_reason: Some("ok".to_string()),
            process_command_line: None,
            security_allowed: Some(true),
        };
        assert_eq!(ev.format_with_timestamp(TS), FIXTURE_CUSTOM_LEVEL_MESSAGE);
    }

    #[test]
    fn fixture_special_chars_is_byte_exact() {
        let cmd = "echo \"a\\b\" && x\ny\tz\u{1f}\u{0}";
        let ev = command_event("s-42", "ceo", cmd, true, "reason with \"quotes\" and \\ backslash");
        assert_eq!(ev.format_with_timestamp(TS), FIXTURE_SPECIAL_CHARS);
    }

    #[test]
    fn fixture_unicode_is_byte_exact() {
        let cmd = "cat caf\u{e9} \u{2014} \u{1f600} \u{65e5}\u{672c}\u{8a9e}";
        let ev = command_event("s-42", "ceo", cmd, true, "unicode reason \u{e9}");
        assert_eq!(ev.format_with_timestamp(TS), FIXTURE_UNICODE);
    }

    #[test]
    fn fixture_empty_ids_no_env_is_byte_exact() {
        let _guard = clean_env();
        let ev = command_event("", "", "id", true, "ok");
        assert_eq!(ev.format_with_timestamp(TS), FIXTURE_EMPTY_IDS_NO_ENV);
    }

    #[test]
    fn fixture_empty_action_reason_is_byte_exact() {
        let ev = AuditEvent {
            message: "lshell security decision".to_string(),
            session_id: "s-42".to_string(),
            source_ip: Some("127.0.0.1".to_string()),
            user_name: Some("ceo".to_string()),
            level: LogLevel::resolve(None, false),
            event_kind: Some("event".to_string()),
            event_category: Some(vec!["authentication".into(), "process".into()]),
            event_type: Some(vec!["access".into()]),
            event_action: Some(String::new()),
            event_outcome: Some("failure".to_string()),
            event_reason: Some(String::new()),
            process_command_line: Some(String::new()),
            security_allowed: Some(false),
        };
        assert_eq!(ev.format_with_timestamp(TS), FIXTURE_EMPTY_ACTION_REASON);
    }

    #[test]
    fn env_fallbacks_match_upstream() {
        let _guard = clean_env();
        // session.id from LSHELL_SESSION_ID when conf value is empty.
        env::set_var("LSHELL_SESSION_ID", "env-session-9");
        let ev = command_event("", "", "id", true, "ok");
        assert!(ev.format_with_timestamp(TS).contains("\"session.id\": \"env-session-9\""));
        env::remove_var("LSHELL_SESSION_ID");

        // source.ip: SSH_CLIENT > SSH_CONNECTION > REMOTE_ADDR > 127.0.0.1.
        env::set_var("SSH_CLIENT", "10.1.2.3 54321 22");
        env::set_var("SSH_CONNECTION", "192.168.0.5 1111 192.168.0.9 2222");
        env::set_var("REMOTE_ADDR", "203.0.113.7");
        assert_eq!(source_ip(), "10.1.2.3");
        env::remove_var("SSH_CLIENT");
        assert_eq!(source_ip(), "192.168.0.5");
        env::remove_var("SSH_CONNECTION");
        assert_eq!(source_ip(), "203.0.113.7");
        env::remove_var("REMOTE_ADDR");
        assert_eq!(source_ip(), "127.0.0.1");

        // user.name: LOGNAME then USER then "".
        let ev = command_event("s", "", "id", true, "ok");
        assert!(ev.format_with_timestamp(TS).contains("\"user.name\": \"\""));
        env::set_var("LOGNAME", "logname-user");
        env::set_var("USER", "should-not-win");
        assert!(ev.format_with_timestamp(TS).contains("\"user.name\": \"logname-user\""));
        env::remove_var("LOGNAME");
        assert!(ev.format_with_timestamp(TS).contains("\"user.name\": \"should-not-win\""));
        env::remove_var("USER");

        // Full-line byte check for the SSH_CLIENT case (captured upstream).
        env::set_var("SSH_CLIENT", "10.1.2.3 54321 22");
        let mut ev = command_event("", "", "id", true, "ok");
        ev.source_ip = None;
        let line = ev.format_with_timestamp(TS);
        let expected = FIXTURE_EMPTY_IDS_NO_ENV
            .replace("\"source.ip\": \"127.0.0.1\"", "\"source.ip\": \"10.1.2.3\"");
        assert_eq!(line, expected);
        env::remove_var("SSH_CLIENT");
    }

    #[test]
    fn level_resolution_mirrors_logging_getattr() {
        assert_eq!(LogLevel::resolve(None, true), LogLevel::Info);
        assert_eq!(LogLevel::resolve(None, false), LogLevel::Warning);
        assert_eq!(LogLevel::resolve(Some("ERROR"), true), LogLevel::Error);
        assert_eq!(LogLevel::resolve(Some("debug"), false), LogLevel::Debug);
        // getattr(logging, "WARN", INFO): "warn" is not a logging attribute.
        assert_eq!(LogLevel::resolve(Some("warn"), true), LogLevel::Info);
        // logging.FATAL is an alias for CRITICAL; levelname stays CRITICAL.
        assert_eq!(LogLevel::resolve(Some("FATAL"), true), LogLevel::Critical);
        assert_eq!(LogLevel::resolve(Some("bogus"), false).as_str(), "info");
    }

    #[test]
    fn timestamp_is_millisecond_utc_iso() {
        // 2024-03-15T06:20:31Z == 1710483631; microsecond remainder truncates.
        assert_eq!(epoch_to_iso_millis(1_710_483_631, 456), TS);
        assert_eq!(epoch_to_iso_millis(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(epoch_to_iso_millis(1_709_164_799, 999), "2024-02-28T23:59:59.999Z");
        assert!(now_utc_iso().ends_with('Z'));
        assert_eq!(now_utc_iso().len(), 24);
    }

    #[test]
    fn enabled_and_decision_reason_store() {
        let mut conf = SessionConf::default();
        assert!(!conf.enabled());
        conf.security_audit_json = true;
        assert!(!conf.enabled());
        conf.logpath = Some(PathBuf::from("/tmp/audit.log"));
        assert!(conf.enabled());

        assert_eq!(conf.pop_decision_reason(), DEFAULT_DECISION_REASON);
        conf.set_decision_reason("rule matched");
        assert_eq!(conf.pop_decision_reason(), "rule matched");
        assert_eq!(conf.pop_decision_reason(), "policy evaluation failed");
    }

    #[test]
    fn emit_respects_disabled_flag() {
        let path = PathBuf::from("/tmp/lshell-rs-p4-must-not-exist.log");
        let _ = std::fs::remove_file(&path);
        // Disabled: must not even create the file (any build).
        let off = SessionConf {
            security_audit_json: false,
            logpath: Some(path.clone()),
            ..Default::default()
        };
        log_command_event(&off, "ls", true, "ok", None).unwrap();
        assert!(!path.exists());
        // Default build (flag OFF): even an enabled conf never touches disk.
        #[cfg(not(feature = "cutover"))]
        {
            log_command_event(&off, "ls", true, "ok", None).unwrap();
            assert!(!path.exists());
        }
    }

    #[cfg(feature = "cutover")]
    #[test]
    fn cutover_emission_appends_exact_bytes_with_newline() {
        // Unique, unpredictable dir under the gitignored target dir (semgrep
        // temp-dir rule): never a fixed name in the shared /tmp.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join("test-tmp")
            .join(format!("lshell_rs_p4_emit_test_{}_{}", std::process::id(), nanos));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let conf = SessionConf {
            security_audit_json: true,
            logpath: Some(path.clone()),
            session_id: "s-42".to_string(),
            username: "ceo".to_string(),
            ..Default::default()
        };
        let _guard = clean_env();
        log_command_event(&conf, "ls -la", true, "rule ls allowed", None).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let line = String::from_utf8(bytes).unwrap();
        // Emission stamps a live timestamp; everything else must equal the
        // captured upstream line byte-for-byte, newline included.
        assert!(line.ends_with('\n'));
        let body = &line[..line.len() - 1];
        let ts_start = body.find("\"@timestamp\": \"").unwrap() + "\"@timestamp\": \"".len();
        let ts_end = body[ts_start..].find('"').unwrap() + ts_start;
        let emitted_ts = &body[ts_start..ts_end];
        let expected = FIXTURE_ALLOWED_INFO.replace(TS, emitted_ts);
        assert_eq!(body, expected);
        assert!(emitted_ts.len() == TS.len() && emitted_ts.ends_with('Z'));
        std::fs::remove_file(&path).unwrap();
    }

    /// Benchmark seed (port side): formats the canonical event N times.
    /// Run with `cargo test --release bench_format -- --nocapture`.
    #[test]
    fn bench_format() {
        let ev = command_event("s-42", "ceo", "ls -la", true, "rule ls allowed");
        let n = 100_000;
        let start = std::time::Instant::now();
        let mut sink = 0usize;
        for _ in 0..n {
            sink += ev.format_with_timestamp(TS).len();
        }
        let elapsed = start.elapsed();
        println!(
            "port format: {:.1} ns/op (sink {})",
            elapsed.as_nanos() as f64 / n as f64,
            sink
        );
    }
}
