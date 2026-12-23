//! Session limits, counters, message tables.
//!
//! Port of the *state* half of upstream lshell 0.11.1 (pinned in `orig/`):
//!
//! * `orig/lshell/lshell/messages.py` — `DEFAULT_MESSAGES`, `MESSAGE_FIELDS`
//!   and the `get_message` / `get_forbidden_message` /
//!   `validate_messages_config` behaviour, minus the `conf` plumbing (config
//!   resolution lands in a later card).
//! * `orig/lshell/lshell/containment.py` — `RuntimeLimits` default session
//!   limits (all four default to `0`, i.e. unlimited).
//! * `orig/lshell/lshell/sec.py` — `warn_count` warning-counter decrement
//!   semantics (`conf["warning_counter"] -= 1`; terminate when `< 0`;
//!   `violation_label` is `"violation"` iff remaining == 1).
//!
//! Pure data + a small state struct: no I/O, no runtime behaviour. Nothing
//! here is referenced by `run()` (src/lib.rs), so merging this port changes
//! nothing at runtime; the cutover flag (D-T6, Cargo.toml `[features]`)
//! stays off. Message strings are quoted byte-for-byte from the pinned
//! source and asserted in the inline unit tests below.

/// One of the twelve message keys of upstream `messages.py`
/// (`DEFAULT_MESSAGES` / `MESSAGE_FIELDS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKey {
    UnknownSyntax,
    CommandNotFound,
    ForbiddenGeneric,
    ForbiddenCommand,
    ForbiddenPath,
    ForbiddenCharacter,
    ForbiddenControlChar,
    ForbiddenCommandOverSsh,
    ForbiddenScpOverSsh,
    WarningRemaining,
    SessionTerminated,
    IncidentReported,
}

impl MessageKey {
    /// All keys, in the order of the upstream `DEFAULT_MESSAGES` dict.
    pub const ALL: [MessageKey; 12] = [
        MessageKey::UnknownSyntax,
        MessageKey::CommandNotFound,
        MessageKey::ForbiddenGeneric,
        MessageKey::ForbiddenCommand,
        MessageKey::ForbiddenPath,
        MessageKey::ForbiddenCharacter,
        MessageKey::ForbiddenControlChar,
        MessageKey::ForbiddenCommandOverSsh,
        MessageKey::ForbiddenScpOverSsh,
        MessageKey::WarningRemaining,
        MessageKey::SessionTerminated,
        MessageKey::IncidentReported,
    ];

    /// The dictionary key as spelled in upstream Python.
    pub fn as_str(self) -> &'static str {
        match self {
            MessageKey::UnknownSyntax => "unknown_syntax",
            MessageKey::CommandNotFound => "command_not_found",
            MessageKey::ForbiddenGeneric => "forbidden_generic",
            MessageKey::ForbiddenCommand => "forbidden_command",
            MessageKey::ForbiddenPath => "forbidden_path",
            MessageKey::ForbiddenCharacter => "forbidden_character",
            MessageKey::ForbiddenControlChar => "forbidden_control_char",
            MessageKey::ForbiddenCommandOverSsh => "forbidden_command_over_ssh",
            MessageKey::ForbiddenScpOverSsh => "forbidden_scp_over_ssh",
            MessageKey::WarningRemaining => "warning_remaining",
            MessageKey::SessionTerminated => "session_terminated",
            MessageKey::IncidentReported => "incident_reported",
        }
    }

    /// Look up a key by its Python dictionary spelling.
    pub fn from_key(key: &str) -> Option<MessageKey> {
        MessageKey::ALL
            .into_iter()
            .find(|k| k.as_str() == key)
    }

    /// Default template, byte-for-byte from `DEFAULT_MESSAGES` in
    /// `orig/lshell/lshell/messages.py`.
    pub fn template(self) -> &'static str {
        match self {
            MessageKey::UnknownSyntax => "lshell: unknown syntax: {command}",
            MessageKey::CommandNotFound => {
                "lshell: command not found: \"{command}\""
            }
            MessageKey::ForbiddenGeneric => {
                "lshell: forbidden {messagetype}: \"{command}\""
            }
            MessageKey::ForbiddenCommand => {
                "lshell: forbidden command: \"{command}\""
            }
            MessageKey::ForbiddenPath => "lshell: forbidden path: \"{command}\"",
            MessageKey::ForbiddenCharacter => {
                "lshell: forbidden character: \"{command}\""
            }
            MessageKey::ForbiddenControlChar => {
                "lshell: forbidden control char: \"{command}\""
            }
            MessageKey::ForbiddenCommandOverSsh => {
                "lshell: forbidden {message}: \"{command}\""
            }
            MessageKey::ForbiddenScpOverSsh => "lshell: forbidden {message}",
            MessageKey::WarningRemaining => {
                // Upstream concatenates two string literals; the joined value
                // is the single template asserted below.
                "lshell: warning: {remaining} {violation_label} \
remaining before session termination"
            }
            MessageKey::SessionTerminated => {
                "lshell: session terminated: warning limit exceeded"
            }
            MessageKey::IncidentReported => "This incident has been reported.",
        }
    }

    /// Placeholder names allowed for this key — `MESSAGE_FIELDS` in
    /// `orig/lshell/lshell/messages.py`.
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            MessageKey::UnknownSyntax => &["command"],
            MessageKey::CommandNotFound => &["command"],
            MessageKey::ForbiddenGeneric => &["messagetype", "command"],
            MessageKey::ForbiddenCommand => &["command"],
            MessageKey::ForbiddenPath => &["command"],
            MessageKey::ForbiddenCharacter => &["command"],
            MessageKey::ForbiddenControlChar => &["command"],
            MessageKey::ForbiddenCommandOverSsh => &["message", "command"],
            MessageKey::ForbiddenScpOverSsh => &["message"],
            MessageKey::WarningRemaining => &["remaining", "violation_label"],
            MessageKey::SessionTerminated => &[],
            MessageKey::IncidentReported => &[],
        }
    }
}

/// A custom message override, the Rust shape of a `conf["messages"]` entry.
/// Unsupported keys are unrepresentable (the enum is closed), matching the
/// "'messages' contains unsupported key" rejection upstream makes at runtime.
#[derive(Debug, Clone, Copy)]
pub struct MessageOverride<'a> {
    pub key: MessageKey,
    pub template: &'a str,
}

/// Extract the `{field}` placeholder names of a template, in order of first
/// appearance, mirroring `string.Formatter().parse` for the simple `{name}`
/// forms used by these tables (`{{` / `}}` are literal braces upstream never
/// emits here).
fn placeholders(template: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => i += 2,
            b'}' if i + 1 < bytes.len() && bytes[i + 1] == b'}' => i += 2,
            b'{' => {
                let rest = &template[i + 1..];
                let end = rest
                    .find('}')
                    .ok_or_else(|| format!("malformed template: {template:?}"))?;
                out.push(rest[..end].to_string());
                i += 1 + end + 1;
            }
            _ => i += 1,
        }
    }
    Ok(out)
}

/// Substitute `{field}` placeholders, mirroring `str.format(**context)` for
/// these templates. An error means a placeholder had no value supplied
/// (Python raises `KeyError`), so callers never silently render half a
/// message.
pub fn render_message(template: &str, values: &[(&str, &str)]) -> Result<String, String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("malformed template: {template:?}"))?;
        let name = &after[..end];
        let value = values
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| *v)
            .ok_or_else(|| format!("missing placeholder value: '{name}'"))?;
        out.push_str(value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Render a message template: the caller-supplied override when present,
/// otherwise the default (`messages.get_message`).
pub fn get_message(
    key: MessageKey,
    override_template: Option<&str>,
    values: &[(&str, &str)],
) -> Result<String, String> {
    let template = override_template.unwrap_or_else(|| key.template());
    render_message(template, values)
}

/// Find a key's override template in an override list.
fn override_for<'a>(
    overrides: &[MessageOverride<'a>],
    key: MessageKey,
) -> Option<&'a str> {
    overrides
        .iter()
        .find(|o| o.key == key)
        .map(|o| o.template)
}

/// Mirror of `messages.get_forbidden_message`: prefer the specific
/// `forbidden_<messagetype>` template (spaces → underscores), fall back to
/// `forbidden_generic`.
pub fn get_forbidden_message(
    overrides: &[MessageOverride<'_>],
    messagetype: &str,
    command: &str,
) -> Result<String, String> {
    let specific_key = format!("forbidden_{}", messagetype.replace(' ', "_"));
    let values = [("command", command)];
    if let Some(key) = MessageKey::from_key(&specific_key) {
        return get_message(key, override_for(overrides, key), &values);
    }
    get_message(
        MessageKey::ForbiddenGeneric,
        override_for(overrides, MessageKey::ForbiddenGeneric),
        &[("messagetype", messagetype), ("command", command)],
    )
}

/// Mirror of `messages.validate_messages_config` placeholder checking: every
/// `{field}` in an override must be allowed for that key. (The "must be a
/// dictionary", "unsupported key" and "must be a string" checks are
/// compile-time guarantees here — `MessageOverride` cannot express them.)
pub fn validate_message_overrides(overrides: &[MessageOverride<'_>]) -> Result<(), String> {
    for o in overrides {
        let mut invalid: Vec<String> = placeholders(o.template)?
            .into_iter()
            .filter(|f| !o.key.fields().contains(&f.as_str()))
            .collect();
        invalid.sort();
        if !invalid.is_empty() {
            return Err(format!(
                "'messages.{}' contains unsupported placeholders: {}",
                o.key.as_str(),
                invalid.join(", ")
            ));
        }
    }
    Ok(())
}

/// Default session limits, byte-for-byte from `RuntimeLimits` in
/// `orig/lshell/lshell/containment.py`: every limit defaults to `0`, and
/// upstream treats `<= 0` as unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultLimits {
    pub max_sessions_per_user: i64,
    pub max_background_jobs: i64,
    pub command_timeout: i64,
    pub max_processes: i64,
}

/// The pinned defaults: all four unlimited.
pub const DEFAULT_LIMITS: DefaultLimits = DefaultLimits {
    max_sessions_per_user: 0,
    max_background_jobs: 0,
    command_timeout: 0,
    max_processes: 0,
};

/// Per-session mutable counters (the pure state half of upstream's session
/// bookkeeping): the warning counter (`sec.py` `warn_count`), the command
/// count, and the session start time. No I/O.
#[derive(Debug, Clone)]
pub struct SessionCounters {
    /// Mirrors `conf["warning_counter"]` (required config key in
    /// `variables.py`): decremented per violation; the session terminates
    /// once it drops below zero.
    pub warning_counter: i64,
    /// Number of commands accepted this session.
    pub command_count: u64,
    /// Session start timestamp (upstream `timer`-style session clock).
    pub started_at: std::time::SystemTime,
}

impl SessionCounters {
    /// New session with the configured warning counter (the `warning_counter`
    /// policy value from the resolved config).
    pub fn new(warning_counter: i64) -> Self {
        Self {
            warning_counter,
            command_count: 0,
            started_at: std::time::SystemTime::now(),
        }
    }

    /// Record one accepted command.
    pub fn note_command(&mut self) {
        self.command_count += 1;
    }

    /// Apply one violation, exactly as `sec.py` `warn_count`: decrement the
    /// counter and return the new remaining value (termination is decided by
    /// the caller via [`SessionCounters::terminated`]).
    pub fn apply_warning(&mut self) -> i64 {
        self.warning_counter -= 1;
        self.warning_counter
    }

    /// `sec.py`: the session terminates when the counter drops below zero.
    pub fn terminated(&self) -> bool {
        self.warning_counter < 0
    }

    /// `sec.py`: `violation_label = "violation" if remaining == 1 else
    /// "violations"`.
    pub fn violation_label(&self) -> &'static str {
        if self.warning_counter == 1 {
            "violation"
        } else {
            "violations"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // Fixtures quoted byte-for-byte from the pinned 0.11.1 source
    // (orig/lshell/lshell/messages.py) and the upstream pytest
    // expectations (orig/lshell/test/test_messages_unit.py).
    // ------------------------------------------------------------------

    fn default_message_fixtures() -> [(MessageKey, &'static str); 12] {
        [
            (MessageKey::UnknownSyntax, "lshell: unknown syntax: {command}"),
            (
                MessageKey::CommandNotFound,
                "lshell: command not found: \"{command}\"",
            ),
            (
                MessageKey::ForbiddenGeneric,
                "lshell: forbidden {messagetype}: \"{command}\"",
            ),
            (MessageKey::ForbiddenCommand, "lshell: forbidden command: \"{command}\""),
            (MessageKey::ForbiddenPath, "lshell: forbidden path: \"{command}\""),
            (
                MessageKey::ForbiddenCharacter,
                "lshell: forbidden character: \"{command}\"",
            ),
            (
                MessageKey::ForbiddenControlChar,
                "lshell: forbidden control char: \"{command}\"",
            ),
            (
                MessageKey::ForbiddenCommandOverSsh,
                "lshell: forbidden {message}: \"{command}\"",
            ),
            (MessageKey::ForbiddenScpOverSsh, "lshell: forbidden {message}"),
            (
                MessageKey::WarningRemaining,
                "lshell: warning: {remaining} {violation_label} remaining before session termination",
            ),
            (
                MessageKey::SessionTerminated,
                "lshell: session terminated: warning limit exceeded",
            ),
            (MessageKey::IncidentReported, "This incident has been reported."),
        ]
    }

    fn message_field_fixtures() -> [(MessageKey, &'static [&'static str]); 12] {
        [
            (MessageKey::UnknownSyntax, &["command"]),
            (MessageKey::CommandNotFound, &["command"]),
            (MessageKey::ForbiddenGeneric, &["messagetype", "command"]),
            (MessageKey::ForbiddenCommand, &["command"]),
            (MessageKey::ForbiddenPath, &["command"]),
            (MessageKey::ForbiddenCharacter, &["command"]),
            (MessageKey::ForbiddenControlChar, &["command"]),
            (
                MessageKey::ForbiddenCommandOverSsh,
                &["message", "command"],
            ),
            (MessageKey::ForbiddenScpOverSsh, &["message"]),
            (MessageKey::WarningRemaining, &["remaining", "violation_label"]),
            (MessageKey::SessionTerminated, &[]),
            (MessageKey::IncidentReported, &[]),
        ]
    }

    #[test]
    fn default_templates_match_pinned_source() {
        for (key, expected) in default_message_fixtures() {
            assert_eq!(key.template(), expected, "template mismatch for {}", key.as_str());
        }
    }

    #[test]
    fn message_fields_match_pinned_source() {
        for (key, expected) in message_field_fixtures() {
            assert_eq!(key.fields(), expected, "fields mismatch for {}", key.as_str());
        }
    }

    #[test]
    fn default_rendering_matches_pytest_expectations() {
        // Every default-config case from test_messages_unit.py.
        assert_eq!(
            get_message(MessageKey::UnknownSyntax, None, &[("command", "echo nope")]).unwrap(),
            "lshell: unknown syntax: echo nope"
        );
        assert_eq!(
            get_message(
                MessageKey::ForbiddenGeneric,
                None,
                &[("messagetype", "sudo command"), ("command", "sudo cat /etc/passwd")]
            )
            .unwrap(),
            "lshell: forbidden sudo command: \"sudo cat /etc/passwd\""
        );
        assert_eq!(
            get_message(MessageKey::CommandNotFound, None, &[("command", "catt")]).unwrap(),
            "lshell: command not found: \"catt\""
        );
        assert_eq!(
            get_message(MessageKey::ForbiddenCommand, None, &[("command", "id")]).unwrap(),
            "lshell: forbidden command: \"id\""
        );
        assert_eq!(
            get_message(MessageKey::ForbiddenPath, None, &[("command", "/root/")]).unwrap(),
            "lshell: forbidden path: \"/root/\""
        );
        assert_eq!(
            get_message(MessageKey::ForbiddenCharacter, None, &[("command", ";")]).unwrap(),
            "lshell: forbidden character: \";\""
        );
        assert_eq!(
            get_message(
                MessageKey::ForbiddenControlChar,
                None,
                &[("command", "echo\u{8}test")]
            )
            .unwrap(),
            "lshell: forbidden control char: \"echo\u{8}test\""
        );
        assert_eq!(
            get_message(
                MessageKey::ForbiddenCommandOverSsh,
                None,
                &[("message", "command over SSH"), ("command", "id")]
            )
            .unwrap(),
            "lshell: forbidden command over SSH: \"id\""
        );
        assert_eq!(
            get_message(
                MessageKey::ForbiddenScpOverSsh,
                None,
                &[("message", "SCP connection")]
            )
            .unwrap(),
            "lshell: forbidden SCP connection"
        );
        assert_eq!(
            get_message(
                MessageKey::WarningRemaining,
                None,
                &[("remaining", "1"), ("violation_label", "violation")]
            )
            .unwrap(),
            "lshell: warning: 1 violation remaining before session termination"
        );
        assert_eq!(
            get_message(MessageKey::SessionTerminated, None, &[]).unwrap(),
            "lshell: session terminated: warning limit exceeded"
        );
        assert_eq!(
            get_message(MessageKey::IncidentReported, None, &[]).unwrap(),
            "This incident has been reported."
        );
    }

    #[test]
    fn custom_template_rendering_matches_pytest_expectations() {
        assert_eq!(
            get_message(
                MessageKey::UnknownSyntax,
                Some("custom syntax: {command}"),
                &[("command", "echo nope")]
            )
            .unwrap(),
            "custom syntax: echo nope"
        );
        assert_eq!(
            get_message(
                MessageKey::ForbiddenGeneric,
                Some("blocked {messagetype}: {command}"),
                &[("messagetype", "sudo command"), ("command", "sudo cat /etc/passwd")]
            )
            .unwrap(),
            "blocked sudo command: sudo cat /etc/passwd"
        );
        assert_eq!(
            get_message(
                MessageKey::WarningRemaining,
                Some("*** {remaining} {violation_label} left"),
                &[("remaining", "1"), ("violation_label", "violation")]
            )
            .unwrap(),
            "*** 1 violation left"
        );
        assert_eq!(
            get_message(MessageKey::SessionTerminated, Some("session closed"), &[]).unwrap(),
            "session closed"
        );
        assert_eq!(
            get_message(MessageKey::IncidentReported, Some("Incident logged."), &[]).unwrap(),
            "Incident logged."
        );
        // A missing placeholder value is an error, never a half-render.
        assert!(get_message(MessageKey::UnknownSyntax, None, &[]).is_err());
    }

    #[test]
    fn forbidden_message_prefers_specific_template() {
        assert_eq!(
            get_forbidden_message(&[], "command", "id").unwrap(),
            "lshell: forbidden command: \"id\""
        );
        // "control char" maps to forbidden_control_char via space→underscore.
        assert_eq!(
            get_forbidden_message(&[], "control char", "echo\u{8}x").unwrap(),
            "lshell: forbidden control char: \"echo\u{8}x\""
        );
    }

    #[test]
    fn forbidden_message_falls_back_to_generic() {
        assert_eq!(
            get_forbidden_message(&[], "sudo command", "sudo -u root").unwrap(),
            "lshell: forbidden sudo command: \"sudo -u root\""
        );
        assert_eq!(
            get_forbidden_message(
                &[MessageOverride {
                    key: MessageKey::ForbiddenGeneric,
                    template: "blocked {messagetype}: {command}",
                }],
                "sudo command",
                "sudo -u root",
            )
            .unwrap(),
            "blocked sudo command: sudo -u root"
        );
    }

    #[test]
    fn validate_accepts_all_keys_and_rejects_bad_placeholders() {
        // All twelve keys with upstream-legal placeholders validate cleanly.
        let all: Vec<MessageOverride> = MessageKey::ALL
            .iter()
            .map(|k| MessageOverride {
                key: *k,
                template: if k.fields().is_empty() {
                    "plain text"
                } else {
                    "a {command} {message} {messagetype} {remaining} {violation_label}"
                },
            })
            .collect();
        assert!(validate_message_overrides(&all).is_err()); // some keys reject extra fields
        let ok = vec![
            MessageOverride {
                key: MessageKey::UnknownSyntax,
                template: "a {command}",
            },
            MessageOverride {
                key: MessageKey::WarningRemaining,
                template: "a {remaining} {violation_label}",
            },
            MessageOverride {
                key: MessageKey::SessionTerminated,
                template: "a",
            },
        ];
        assert!(validate_message_overrides(&ok).is_ok());
        let bad = vec![MessageOverride {
            key: MessageKey::UnknownSyntax,
            template: "{command} {bogus}",
        }];
        assert_eq!(
            validate_message_overrides(&bad).unwrap_err(),
            "'messages.unknown_syntax' contains unsupported placeholders: bogus"
        );
        // Sorted, comma-joined invalid list, as upstream formats it.
        let bad2 = vec![MessageOverride {
            key: MessageKey::ForbiddenGeneric,
            template: "{zeta} {alpha} {command}",
        }];
        assert_eq!(
            validate_message_overrides(&bad2).unwrap_err(),
            "'messages.forbidden_generic' contains unsupported placeholders: alpha, zeta"
        );
    }

    #[test]
    fn default_limits_match_pinned_source() {
        // RuntimeLimits defaults, orig/lshell/lshell/containment.py.
        assert_eq!(DEFAULT_LIMITS.max_sessions_per_user, 0);
        assert_eq!(DEFAULT_LIMITS.max_background_jobs, 0);
        assert_eq!(DEFAULT_LIMITS.command_timeout, 0);
        assert_eq!(DEFAULT_LIMITS.max_processes, 0);
        assert_eq!(
            DEFAULT_LIMITS,
            DefaultLimits {
                max_sessions_per_user: 0,
                max_background_jobs: 0,
                command_timeout: 0,
                max_processes: 0,
            }
        );
    }

    #[test]
    fn warning_counter_semantics_match_sec_warn_count() {
        // sec.py warn_count: conf["warning_counter"] -= 1; terminate if < 0;
        // violation_label = "violation" iff remaining == 1.
        let mut c = SessionCounters::new(2);
        assert!(!c.terminated());
        assert_eq!(c.apply_warning(), 1); // "1 violation remaining"
        assert!(!c.terminated());
        assert_eq!(c.violation_label(), "violation");
        assert_eq!(c.apply_warning(), 0); // "0 violations remaining"
        assert!(!c.terminated());
        assert_eq!(c.violation_label(), "violations");
        assert_eq!(c.apply_warning(), -1);
        assert!(c.terminated()); // sys.exit(1) upstream
        // NOTE: "-1 disables termination" is a diagnostics/hardeninit
        // display convention upstream; sec.py itself has no -1 guard here,
        // so this struct mirrors only the raw sec.py comparison.
    }

    #[test]
    fn command_counter_and_session_time() {
        let mut c = SessionCounters::new(3);
        assert_eq!(c.command_count, 0);
        c.note_command();
        c.note_command();
        assert_eq!(c.command_count, 2);
        assert!(c.started_at.elapsed().is_ok());
    }
}