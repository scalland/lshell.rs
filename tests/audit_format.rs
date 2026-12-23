//! Card T5 — integration tests: audit/JSON log format byte-parity (G1).
//!
//! Every `expected_line` under `tests/fixtures/audit/` was produced by
//! *executing* the pinned upstream lshell 0.11.1 formatter
//! (`orig/lshell/lshell/audit.py`, `EcsJsonFormatter.format`) on records
//! built exactly the way upstream `log_security_event` builds them — the
//! samples are the pinned source's own output, quoted byte-for-byte, not
//! hand-typed. The port (`lshell_rs::audit`) must reproduce those bytes
//! exactly: parity beats prettiness.
//!
//! Coverage required by the card: command allow/deny decisions, the
//! login/logout hooks, warning-counter events, the startup containment
//! event from `cli.py`, upstream's truthiness omissions for empty optional
//! fields, `ensure_ascii` escaping (controls + astral-plane surrogate
//! pairs), and the session-id / source-ip / username env fallback chains.
//!
//! The operational tracing JSON stack (D10, phase 5) is out of scope: this
//! file only pins the P4 byte-exact port. Emission side effects stay
//! behind the `cutover` feature (D-T6); the formatter is pure and always
//! compiled, so these tests need no flags.

use std::env;
use std::fs;
use std::path::Path;

use serde_json::Value;

use lshell_rs::audit::{
    log_command_event, AuditEvent, LogLevel, SessionConf, DEFAULT_DECISION_REASON, ECS_VERSION,
};

/// Fixtures live with the test (cargo sets CWD to the crate root).
const FIXTURE_DIR: &str = "tests/fixtures/audit";

/// Every env var the audit formatter's fallback chain consults.
const ENV_KEYS: [&str; 6] = [
    "SSH_CLIENT",
    "SSH_CONNECTION",
    "REMOTE_ADDR",
    "LOGNAME",
    "USER",
    "LSHELL_SESSION_ID",
];

/// Scenario names the card requires; the corpus must contain all of them.
const REQUIRED_SCENARIOS: [&str; 9] = [
    "allowed_command_info",
    "denied_command_warning",
    "login_hook_info",
    "logout_hook_info",
    "warning_counter_denied",
    "session_start_containment",
    "omitted_optional_fields",
    "escaping_special_chars",
    "unicode_ensure_ascii",
];

fn load_fixtures() -> Vec<(String, Value)> {
    let mut entries = Vec::new();
    let rd = fs::read_dir(FIXTURE_DIR).unwrap_or_else(|e| {
        panic!("fixture dir {FIXTURE_DIR} missing: {e}");
    });
    for entry in rd {
        let path = entry.expect("readable fixture dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let value: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
        let name = path
            .file_stem()
            .expect("fixture file stem")
            .to_string_lossy()
            .into_owned();
        entries.push((name, value));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(!entries.is_empty(), "no fixtures found in {FIXTURE_DIR}");
    entries
}

fn req_str(value: &Value, key: &str, fixture: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("fixture {fixture}: missing string field {key}"))
        .to_string()
}

fn opt_str(value: &Value, key: &str) -> Option<String> {
    match value.get(key) {
        Some(v) if !v.is_null() => Some(
            v.as_str()
                .unwrap_or_else(|| panic!("fixture field {key} must be string or null"))
                .to_string(),
        ),
        _ => None,
    }
}

fn str_list(value: &Value, key: &str, fixture: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("fixture {fixture}: missing array field {key}"))
        .iter()
        .map(|v| {
            v.as_str()
                .unwrap_or_else(|| panic!("fixture {fixture}: {key} entry not a string"))
                .to_string()
        })
        .collect()
}

/// Build the `AuditEvent` exactly the way the port's `log_security_event`
/// builds it from a `log_security_event` call, from one fixture's `event`
/// block. `source_ip: null` mirrors the upstream env-chain resolution
/// (the resolver runs at format time; the fixture pins the env).
fn build_event(fixture: &Value, name: &str) -> AuditEvent {
    let event = &fixture["event"];
    if event.get("message").is_none() {
        panic!("fixture {name}: missing event object");
    }
    AuditEvent {
        message: req_str(event, "message", name),
        session_id: req_str(event, "session_id", name),
        source_ip: opt_str(event, "source_ip"),
        user_name: Some(req_str(event, "user_name", name)),
        level: LogLevel::resolve(
            opt_str(event, "level").as_deref(),
            event
                .get("allowed")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| panic!("fixture {name}: missing bool allowed")),
        ),
        event_kind: Some(req_str(event, "event_kind", name)),
        event_category: Some(str_list(event, "event_category", name)),
        event_type: Some(str_list(event, "event_type", name)),
        event_action: Some(req_str(event, "event_action", name)),
        event_outcome: Some(req_str(event, "event_outcome", name)),
        event_reason: Some(req_str(event, "event_reason", name)),
        process_command_line: Some(req_str(event, "process_command_line", name)),
        security_allowed: event
            .get("security_allowed")
            .and_then(Value::as_bool),
    }
}

fn expected_line(fixture: &Value, name: &str) -> String {
    req_str(fixture, "expected_line", name)
}

fn fixture_timestamp(fixture: &Value, name: &str) -> String {
    req_str(fixture, "timestamp", name)
}

/// Compare one fixture's formatted line against the pinned-source bytes,
/// collecting (rather than aborting on) mismatches so a single run shows
/// every deviation.
fn check_fixture(name: &str, fixture: &Value, mismatches: &mut Vec<String>) {
    let event = build_event(fixture, name);
    let got = event.format_with_timestamp(&fixture_timestamp(fixture, name));
    let want = expected_line(fixture, name);
    if got != want {
        mismatches.push(format!(
            "fixture {name}:\n  expected (pinned 0.11.1): {want}\n  actual (port):          {got}"
        ));
        return;
    }
    // The formatter returns the line body; the upstream handler appends
    // the terminator, so the formatted value must never contain a newline.
    if got.contains('\n') {
        mismatches.push(format!("fixture {name}: formatted line contains a newline"));
    }
    // And it must still be valid JSON (Python json.dumps output is).
    if serde_json::from_str::<Value>(&got).is_err() {
        mismatches.push(format!("fixture {name}: formatted line is not valid JSON"));
    }
}

/// Core parity gate: every env-independent fixture must match the pinned
/// source's own output byte-for-byte. These fixtures pass explicit
/// session id / source ip / username, so the formatter never consults the
/// environment and the test is safe to run in parallel.
#[test]
fn audit_lines_match_pinned_source_byte_for_byte() {
    let mut mismatches = Vec::new();
    for (name, fixture) in load_fixtures() {
        if fixture.get("env").is_some() {
            continue; // env-dependent fixtures run in their own test below
        }
        check_fixture(&name, &fixture, &mut mismatches);
    }
    assert!(
        mismatches.is_empty(),
        "audit format parity broken:\n{}",
        mismatches.join("\n")
    );
}

/// Env-fallback fixtures (session.id from LSHELL_SESSION_ID, source.ip
/// through the SSH chain, user.name from LOGNAME/USER) in ONE test: they
/// mutate process env, so they must not race. Each fixture starts from a
/// fully cleared env, exactly like the generator that captured the bytes.
#[test]
fn env_fallback_fixtures_match_pinned_source_byte_for_byte() {
    let mut mismatches = Vec::new();
    let fixtures: Vec<(String, Value)> = load_fixtures()
        .into_iter()
        .filter(|(_, f)| f.get("env").is_some())
        .collect();
    assert!(
        !fixtures.is_empty(),
        "no env-fallback fixtures found in {FIXTURE_DIR}"
    );
    for (name, fixture) in fixtures {
        for key in ENV_KEYS {
            env::remove_var(key);
        }
        if let Some(set) = fixture.get("env").and_then(|e| e.get("set")) {
            let obj = set
                .as_object()
                .unwrap_or_else(|| panic!("fixture {name}: env.set must be an object"));
            for (k, v) in obj {
                env::set_var(k, v.as_str().unwrap_or_else(|| {
                    panic!("fixture {name}: env.set[{k}] must be a string")
                }));
            }
        }
        check_fixture(&name, &fixture, &mut mismatches);
    }
    for key in ENV_KEYS {
        env::remove_var(key);
    }
    assert!(
        mismatches.is_empty(),
        "audit env-fallback parity broken:\n{}",
        mismatches.join("\n")
    );
}

/// The card requires the corpus to cover the login/logout hooks, the
/// warning-counter event and the startup containment event — pin the
/// scenario list so a fixture cannot be silently dropped.
#[test]
fn fixture_corpus_covers_required_scenarios() {
    let names: Vec<String> = load_fixtures().into_iter().map(|(n, _)| n).collect();
    let mut missing = Vec::new();
    for scenario in REQUIRED_SCENARIOS {
        if !names.iter().any(|n| n == scenario) {
            missing.push(scenario.to_string());
        }
    }
    assert!(
        missing.is_empty(),
        "missing required audit fixture scenarios: {missing:?}"
    );
}

/// Constants quoted from the pinned source (`audit.py` module level).
#[test]
fn pinned_source_constants_match() {
    assert_eq!(ECS_VERSION, "8.11.0");
    assert_eq!(DEFAULT_DECISION_REASON, "policy evaluation failed");
}

/// Upstream `enabled(conf)`: audit fires only with the switch AND a log
/// path; `pop_decision_reason` stores, returns once, then defaults.
#[test]
fn session_conf_gate_and_decision_reason() {
    let mut conf = SessionConf::default();
    assert!(!conf.enabled(), "default conf must not emit audit");
    conf.security_audit_json = true;
    assert!(!conf.enabled(), "switch alone is not enough");
    conf.logpath = Some("target/test-tmp/t5-audit.log".into());
    assert!(conf.enabled(), "switch + path enables audit");

    assert_eq!(conf.pop_decision_reason(), DEFAULT_DECISION_REASON);
    conf.set_decision_reason("rule matched");
    assert_eq!(conf.pop_decision_reason(), "rule matched");
    assert_eq!(
        conf.pop_decision_reason(),
        DEFAULT_DECISION_REASON,
        "reason must be popped exactly once"
    );
}

/// A disabled conf must be a silent no-op: no file is created, not even
/// empty (upstream `log_security_event` early-returns).
#[test]
fn disabled_conf_emits_no_file() {
    let path = Path::new("target/test-tmp/t5-disabled-audit.log");
    let _ = fs::remove_file(path);
    let mut conf = SessionConf::default();
    conf.security_audit_json = false;
    conf.logpath = Some(path.to_path_buf());
    log_command_event(&conf, "ls -la", true, "ok", None)
        .expect("disabled audit must be an Ok no-op");
    assert!(
        !path.exists(),
        "disabled audit conf must not create {}",
        path.display()
    );
}