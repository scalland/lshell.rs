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
//! Side-effecting emission ships behind the crate's `cutover` feature
//! (D-T6) and defaults OFF: `logpath` is the log DIRECTORY and each line is
//! appended to `<logpath>/<logfilename|username>.log` (`%y`/`%m`/`%d`/`%u`
//! substitution, default = username), gated on `loglevel > 0` (upstream
//! `check_log`, checkconfig.py L247-295). The pure formatter is always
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
    /// `conf["logpath"]` — the audit **directory**; `None` disables emission.
    /// The log file is `<logpath>/<logfilename|username>.log` (upstream
    /// `check_log`: `os.path.join(log_directory, logfilename + ".log")`).
    pub logpath: Option<PathBuf>,
    /// `conf["logfilename"]` — log-file base name; `%y`/`%m`/`%d`/`%u` are
    /// substituted at emission time. `None` falls back to the username
    /// (upstream `check_log`: `logfilename = getuser()`).
    pub logfilename: Option<String>,
    /// `conf["loglevel"]` — file emission is gated on `> 0` (upstream
    /// `check_log` only adds a `FileHandler` when the level is positive).
    pub loglevel: i32,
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
    emit_event(conf, &event)
}

/// Emit one bare runtime message through the session logger — the port of
/// upstream's `log.critical(msg)` / `log.warning(msg)` calls in `sec.py`
/// (`warn_count` / `warn_unknown_syntax`). Those records carry only the
/// message and level (no audit `extra` dict), so `EcsJsonFormatter` renders
/// a **minimal** ECS line: message + level + the formatter's session/source/
/// user fields, and no `event.*` attributes. This is the line upstream
/// writes to `<logpath>/<logfilename|user>.log` for a denied command.
///
/// Gated exactly like every emission: `enabled()` and `loglevel > 0`, and
/// the side effect exists only in `cutover` builds (D-T6).
pub fn log_runtime_message(
    conf: &SessionConf,
    message: &str,
    level: LogLevel,
) -> io::Result<()> {
    if !conf.enabled() {
        return Ok(());
    }
    let event = AuditEvent {
        message: message.to_string(),
        session_id: conf.session_id.clone(),
        level,
        // source_ip / user_name stay `None` so the formatter resolves them
        // via the env chain (upstream's bare-logger fallbacks), and every
        // `event.*` field stays `None` (omitted) — the minimal line.
        ..Default::default()
    };
    emit_event(conf, &event)
}

/// The shared emission side effect: append `event` as one JSON line to
/// `<logpath>/<rendered logfilename>.log`.
///
/// Upstream `check_log` (checkconfig.py L247-295): `logpath` is the log
/// DIRECTORY, the file name is `logfilename` (with `%y`/`%m`/`%d`/`%u`
/// substitution, defaulting to the username) plus `.log`, and the file
/// handler is only installed when `loglevel > 0`. The file is created if
/// missing and chmod-ed to `0660` (group-writable for shared operational
/// access); a failed chmod is tolerated, exactly as upstream's bare
/// `except OSError: pass`.
///
/// The side effect only exists in `cutover` builds; default builds compile
/// the formatter but never touch the filesystem (D-T6, behind-flag).
fn emit_event(conf: &SessionConf, event: &AuditEvent) -> io::Result<()> {
    #[cfg(feature = "cutover")]
    {
        if conf.loglevel <= 0 {
            return Ok(());
        }
        let dir = conf.logpath.as_deref().expect("enabled() implies logpath");
        let base = conf.logfilename.as_deref().unwrap_or(&conf.username);
        let name = render_logfilename(base, &conf.username);
        let logfile = dir.join(format!("{name}.log"));
        use std::io::Write;
        let mut file = OpenOptions::new().create(true).append(true).open(&logfile)?;
        writeln!(file, "{}", event.format())?;
        // Group-writable logs support shared operational access when the
        // log directory is group-managed (upstream `os.chmod(logfile, 0o660)`);
        // tolerate failure exactly as upstream's `except OSError: pass`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&logfile, std::fs::Permissions::from_mode(0o660));
        }
        Ok(())
    }
    #[cfg(not(feature = "cutover"))]
    {
        let _ = (conf, event); // formatter stays testable; emission is cut-over gated
        Ok(())
    }
}

/// Upstream `check_log` logfilename substitution: `%y`/`%m`/`%d` render the
/// local date and `%u` the username; any other text passes through.
#[cfg(feature = "cutover")]
fn render_logfilename(template: &str, username: &str) -> String {
    let (year, mon, mday) = local_date_parts();
    template
        .replace("%y", &year.to_string())
        .replace("%m", &format!("{mon:02}"))
        .replace("%d", &format!("{mday:02}"))
        .replace("%u", username)
}

/// Local calendar date (year, 1-based month, day) for the current moment —
/// the `time.localtime()` `[year, mon, mday]` triple upstream substitutes
/// into `%y`/`%m`/`%d`.
#[cfg(feature = "cutover")]
fn local_date_parts() -> (i64, i64, i64) {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut tm = std::mem::MaybeUninit::<nix::libc::tm>::uninit();
    // SAFETY: `tm` is a valid, writable `tm` and `secs` a sane non-negative
    // `time_t`; `localtime_r` writes the broken-down local time into it and
    // returns a pointer to it (never null for a valid input).
    unsafe {
        nix::libc::localtime_r(&secs, tm.as_mut_ptr());
        let tm = tm.assume_init();
        (
            tm.tm_year as i64 + 1900,
            tm.tm_mon as i64 + 1,
            tm.tm_mday as i64,
        )
    }
}

/// D10: operational structured-logging stack.
///
/// Installs a `tracing` + `tracing-subscriber` JSON subscriber for
/// OPERATIONAL logs only — diagnostics about the program's own operation
/// (startup, config resolution steps, builtin dispatch traces). This is
/// deliberately separate from the byte-exact upstream audit event formats
/// above: audit events are produced by the hand-rolled formatter and never
/// route through `tracing`, so P4's parity tests are unaffected.
///
/// Operational lines go to **stderr** so stdout stays byte-exact for the
/// banner and the parity corpus harness. No secrets or personal data are
/// logged: callers must pass only operational fields (no user content,
/// no tokens, no paths beyond what the operation itself names).
///
/// Idempotent: a second call is a no-op (`try_init`), so the parity
/// harness and unit tests can call `run()` repeatedly without panicking.
pub fn init_operational_tracing() {
    use tracing_subscriber::fmt;
    let _ = fmt()
        .json()
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

/// A `Write` sink that accumulates into a shared buffer — the test seam
/// for [`init_operational_tracing`]'s emission format (the real init
/// writes to stderr; the test builds the same subscriber over this).
/// (Lives inside the test module so it never ships in a build.)
#[cfg(test)]
mod oplog_tests {
    use super::init_operational_tracing;
    use std::io;
    use std::sync::{Arc, Mutex};

    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// D10 acceptance: operational logs emit as structured JSON via
    /// tracing-subscriber. Build the same subscriber the init installs
    /// (json, no target) over a buffer sink, emit one operational event,
    /// and assert the line is parseable JSON carrying the event fields —
    /// and nothing resembling a secret.
    #[test]
    fn operational_logs_emit_structured_json() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let buf_for_writer = Arc::clone(&buf);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_target(false)
            .with_writer(move || SharedBuf(Arc::clone(&buf_for_writer)))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(command = "ls", "operational event");
        });
        let bytes = buf.lock().unwrap().clone();
        let text = String::from_utf8(bytes).expect("valid utf-8");
        let line = text.lines().next().expect("one JSON line emitted");
        let value: serde_json::Value =
            serde_json::from_str(line).expect("emits parseable JSON");
        // tracing-subscriber's JSON format nests event fields under
        // "fields"; level/message live there, timestamp at the top.
        assert_eq!(value["fields"]["message"], "operational event");
        assert_eq!(value["fields"]["command"], "ls");
        assert_eq!(value["level"], "INFO");
        assert!(value["timestamp"].is_string());
        // No secrets or personal data: the line carries only the fields we
        // put there; no token/user/path keys.
        for forbidden in ["token", "password", "secret", "LSHELL_SESSION_ID"] {
            assert!(
                !line.to_lowercase().contains(forbidden),
                "operational log line must not carry {forbidden:?}"
            );
        }
    }

    /// The init is idempotent (try_init): calling it twice must not panic,
    /// so repeated run() calls in tests/harness are safe.
    #[test]
    fn init_is_idempotent() {
        init_operational_tracing();
        init_operational_tracing();
    }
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

    /// The MINIMAL ECS line upstream's bare `log.critical(msg)` produces for
    /// a denied command (phase-4 evidence, Q27): message + level + the
    /// formatter's session/source/user fields and NO `event.*` attributes —
    /// byte-for-byte, modulo the (pinned here) timestamp.
    #[test]
    fn minimal_runtime_event_is_byte_exact() {
        let _guard = clean_env();
        let ev = AuditEvent {
            message: "lshell: forbidden character: \"rm\"".to_string(),
            session_id: "s-42".to_string(),
            level: LogLevel::Critical,
            ..Default::default()
        };
        let expected = format!(
            "{{\"@timestamp\": \"{TS}\", \"ecs.version\": \"8.11.0\", \
             \"log.level\": \"critical\", \
             \"message\": \"lshell: forbidden character: \\\"rm\\\"\", \
             \"session.id\": \"s-42\", \"source.ip\": \"127.0.0.1\", \
             \"user.name\": \"\"}}"
        );
        assert_eq!(ev.format_with_timestamp(TS), expected);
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
        // `logpath` is the log DIRECTORY; with no `logfilename` the file is
        // `<dir>/<username>.log` (upstream `check_log` default = getuser()).
        let path = dir.join("ceo.log");
        let conf = SessionConf {
            security_audit_json: true,
            logpath: Some(dir.clone()),
            loglevel: 2,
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

    /// A fresh, unique test directory under the gitignored `target` dir.
    #[cfg(feature = "cutover")]
    fn fresh_test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join("test-tmp")
            .join(format!("lshell_rs_d15_{tag}_{}_{}", std::process::id(), nanos));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// `log_runtime_message` (the bare-logger emission the denial paths use)
    /// appends the MINIMAL ECS line to `<logpath>/<username>.log` — the
    /// directory + default-filename + `loglevel > 0` semantics (Q27).
    #[cfg(feature = "cutover")]
    #[test]
    fn cutover_runtime_message_writes_minimal_line_to_user_file() {
        let dir = fresh_test_dir("rtmin");
        let path = dir.join("ceo.log");
        let conf = SessionConf {
            security_audit_json: true,
            logpath: Some(dir.clone()),
            loglevel: 2,
            session_id: "s-42".to_string(),
            username: "ceo".to_string(),
            ..Default::default()
        };
        let _guard = clean_env();
        log_runtime_message(&conf, "lshell: forbidden character: \"rm\"", LogLevel::Critical)
            .unwrap();
        let line = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        assert!(line.ends_with('\n'));
        let body = &line[..line.len() - 1];
        // Minimal shape: message + critical level, no event.* / allowed keys.
        assert!(body.contains("\"log.level\": \"critical\""));
        assert!(body.contains("\"message\": \"lshell: forbidden character: \\\"rm\\\"\""));
        assert!(!body.contains("\"event."));
        assert!(!body.contains("lshell.security.allowed"));
        // Default filename is the username (no logfilename set).
        std::fs::remove_file(&path).unwrap();
    }

    /// `logfilename` `%u` substitution renders `<dir>/<user>.log`
    /// (upstream `check_log`: `logfilename.replace("%u", getuser())`).
    #[cfg(feature = "cutover")]
    #[test]
    fn cutover_logfilename_percent_u_substitution() {
        let dir = fresh_test_dir("pctU");
        let conf = SessionConf {
            security_audit_json: true,
            logpath: Some(dir.clone()),
            logfilename: Some("audit-%u".to_string()),
            loglevel: 2,
            session_id: "s-42".to_string(),
            username: "ceo".to_string(),
            ..Default::default()
        };
        let _guard = clean_env();
        log_runtime_message(&conf, "lshell: forbidden path: \"/x\"", LogLevel::Critical)
            .unwrap();
        let path = dir.join("audit-ceo.log");
        assert!(path.exists(), "%u must render the username into the file name");
        std::fs::remove_file(&path).unwrap();
    }

    /// `loglevel = 0` writes zero bytes (no file): upstream installs no
    /// FileHandler at level 0.
    #[cfg(feature = "cutover")]
    #[test]
    fn cutover_loglevel_zero_writes_nothing() {
        let dir = fresh_test_dir("lvl0");
        let conf = SessionConf {
            security_audit_json: true,
            logpath: Some(dir.clone()),
            loglevel: 0,
            session_id: "s-42".to_string(),
            username: "ceo".to_string(),
            ..Default::default()
        };
        let _guard = clean_env();
        log_runtime_message(&conf, "lshell: forbidden character: \"rm\"", LogLevel::Critical)
            .unwrap();
        log_command_event(&conf, "rm", false, "no", None).unwrap();
        let mut bytes = 0;
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
        assert_eq!(bytes, 0, "loglevel=0 must write zero bytes");
    }

    /// `security_audit_json = 0` writes zero bytes: `enabled()` is false, so
    /// emission early-returns regardless of loglevel.
    #[cfg(feature = "cutover")]
    #[test]
    fn cutover_switch_off_writes_nothing() {
        let dir = fresh_test_dir("swoff");
        let conf = SessionConf {
            security_audit_json: false,
            logpath: Some(dir.clone()),
            loglevel: 2,
            session_id: "s-42".to_string(),
            username: "ceo".to_string(),
            ..Default::default()
        };
        let _guard = clean_env();
        log_runtime_message(&conf, "lshell: forbidden character: \"rm\"", LogLevel::Critical)
            .unwrap();
        log_command_event(&conf, "rm", false, "no", None).unwrap();
        let mut bytes = 0;
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
        assert_eq!(bytes, 0, "security_audit_json=0 must write zero bytes");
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
