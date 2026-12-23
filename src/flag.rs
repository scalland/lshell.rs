//! Feature-flag plumbing (D-T6): compile-time `cutover` feature + env check.
//!
//! The port ships behind the `cutover` cargo feature (declared in
//! `Cargo.toml`), **off by default**, until the CEO's cut-over decision.
//!
//! Enabled means *both* conditions hold:
//!
//! 1. the binary was built with `--features cutover` (compile-time), **and**
//! 2. the environment variable [`CUTOVER_ENV`] is set to a non-empty value.
//!
//! The kill switch is simply keeping the flag: unset the env var (or rebuild
//! without the feature) and the default behaviour returns. A dedicated removal
//! card is scheduled post-cut-over; this module must not be wired to any
//! behaviour change until then.
//!
//! The `LSHELL_` env prefix follows the project's existing convention (see
//! `LSHELL_SESSION_ID` in the audit module).

use std::env;
use std::ffi::OsString;

/// Environment variable consulted (in addition to the compile-time feature).
///
/// The flag is env-enabled when the variable is **present and non-empty**;
/// an empty value counts as unset (no accidental enablement from an exported
/// but blank variable).
pub const CUTOVER_ENV: &str = "LSHELL_CUTOVER";

/// Compile-time half of the gate: true only in `--features cutover` builds.
#[inline]
pub const fn feature_enabled() -> bool {
    cfg!(feature = "cutover")
}

/// Env half of the gate: `LSHELL_CUTOVER` present and non-empty.
fn env_enabled() -> bool {
    env::var_os(CUTOVER_ENV).is_some_and(|v| !v.is_empty())
}

/// The cutover flag is on only when the compile-time feature is on **and**
/// the env check passes. Default builds (no feature) always return `false`,
/// regardless of the environment.
pub fn is_enabled() -> bool {
    feature_enabled() && env_enabled()
}

/// Single-string flag state for the delivery report (G4).
///
/// Reports the combined state plus both halves, e.g.:
/// `cutover=OFF (default; feature=off, env LSHELL_CUTOVER unset)` or
/// `cutover=ON (feature=on, env LSHELL_CUTOVER set)`.
pub fn status() -> String {
    let feature = if feature_enabled() { "on" } else { "off" };
    let env_state = match env::var_os(CUTOVER_ENV) {
        Some(v) if !v.is_empty() => "set",
        Some(_) => "empty",
        None => "unset",
    };
    let state = if is_enabled() { "ON" } else { "OFF" };
    let default_note = if feature_enabled() { "" } else { " (default)" };
    format!(
        "cutover={state}{default_note}; feature={feature}, env {CUTOVER_ENV} {env_state}"
    )
}

/// True when the given value counts as "set" for the env check (present and
/// non-empty). Exposed for tests and any future call-site validation.
pub fn env_value_is_set(value: Option<&OsString>) -> bool {
    value.is_some_and(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::{Mutex, MutexGuard};

    // Env-mutating tests must not race each other (cargo test runs them in
    // parallel threads); same pattern as the audit module's ENV_LOCK.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn lock_env() -> MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// In a default build (feature off) the flag is off no matter what the
    /// environment says; in a feature build the env check decides.
    #[test]
    fn enabled_requires_feature_and_env() {
        let _guard = lock_env();
        env::remove_var(CUTOVER_ENV);

        if cfg!(not(feature = "cutover")) {
            // Default build: compile-time gate is off, env cannot enable it.
            env::set_var(CUTOVER_ENV, "1");
            assert!(!is_enabled(), "default build must never be enabled");
            env::remove_var(CUTOVER_ENV);
        }
        assert!(!is_enabled(), "feature on + env unset must be off");

        env::set_var(CUTOVER_ENV, "1");
        let expected = cfg!(feature = "cutover");
        assert_eq!(is_enabled(), expected, "feature on + env set");

        // Empty value counts as unset.
        env::set_var(CUTOVER_ENV, "");
        assert!(!is_enabled(), "empty env value must be off");
        env::remove_var(CUTOVER_ENV);
    }

    /// The default (no-feature) build reports OFF, suitable for the delivery
    /// report's flag-state assertion (G4).
    #[test]
    fn status_is_reportable_single_string() {
        let _guard = lock_env();
        env::remove_var(CUTOVER_ENV);

        let s = status();
        assert!(s.starts_with("cutover="), "status starts with state: {s}");
        if cfg!(not(feature = "cutover")) {
            assert!(s.contains("cutover=OFF (default"), "default build: {s}");
            assert!(s.contains("feature=off"), "default build: {s}");
        } else {
            assert!(s.contains("cutover=OFF; feature=on"), "feature-only: {s}");
        }

        env::set_var(CUTOVER_ENV, "1");
        let s = status();
        if cfg!(feature = "cutover") {
            assert!(s.contains("cutover=ON"), "enabled build+env: {s}");
        } else {
            assert!(s.contains("cutover=OFF (default"), "env alone: {s}");
        }
        env::remove_var(CUTOVER_ENV);
    }

    /// The env-value semantics helper: present-and-non-empty is the rule.
    #[test]
    fn env_value_semantics() {
        assert!(env_value_is_set(Some(&OsString::from("1"))));
        assert!(env_value_is_set(Some(&OsString::from("anything"))));
        assert!(!env_value_is_set(Some(&OsString::new())));
        assert!(!env_value_is_set(None));
    }

    /// Compile-time half agrees with the actual cfg, in every build.
    #[test]
    fn feature_matches_cfg() {
        assert_eq!(feature_enabled(), cfg!(feature = "cutover"));
    }
}