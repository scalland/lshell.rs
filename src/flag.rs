//! Feature-flag plumbing (D-T6): the compile-time `cutover` feature.
//!
//! # History
//!
//! The port originally shipped behind a two-part flag: the compile-time
//! `cutover` cargo feature (default off) AND the `LSHELL_CUTOVER`
//! environment variable. At the CEO's cut-over decision (2026-12-24,
//! board `cutover switch`) the flag became the *default* build: the
//! ported interactive shell runs out of the box, and the env half was
//! removed. The kill switch is now the build itself:
//! `cargo build --no-default-features` restores the phase-1 stub
//! behaviour (banner only, exit 0). A dedicated flag-removal card is
//! scheduled post-stabilisation; until then this module keeps the
//! single-string status report for delivery/gate tooling.

/// Compile-time half of the (former) gate: true in every default build
/// now that `cutover` is a default feature; false only when the crate is
/// built with `--no-default-features`.
#[inline]
pub const fn feature_enabled() -> bool {
    cfg!(feature = "cutover")
}

/// The shell runs whenever the feature is compiled in (the default).
pub fn is_enabled() -> bool {
    feature_enabled()
}

/// Single-string flag state for the delivery report (G4).
///
/// Reports the combined state plus the feature half, e.g.
/// `cutover=ON; feature=on` (default build) or
/// `cutover=OFF; feature=off` (`--no-default-features` build).
pub fn status() -> String {
    let feature = if feature_enabled() { "on" } else { "off" };
    let state = if is_enabled() { "ON" } else { "OFF" };
    let default_note = if feature_enabled() { "" } else { " (default)" };
    format!("cutover={state}{default_note}; feature={feature}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    /// `is_enabled` mirrors the compile-time feature: default builds
    /// (feature on) are always enabled; `--no-default-features` builds
    /// are never enabled, regardless of any environment.
    #[test]
    fn enabled_is_compile_time_only() {
        assert_eq!(is_enabled(), feature_enabled());
        // The env var no longer gates anything: even a stale export
        // cannot enable or disable the shell.
        let prev = env::var_os("LSHELL_CUTOVER");
        env::set_var("LSHELL_CUTOVER", "");
        assert_eq!(is_enabled(), feature_enabled(), "empty env must not matter");
        env::set_var("LSHELL_CUTOVER", "1");
        assert_eq!(is_enabled(), feature_enabled(), "set env must not matter");
        match prev {
            Some(v) => env::set_var("LSHELL_CUTOVER", v),
            None => env::remove_var("LSHELL_CUTOVER"),
        }
    }

    /// The status string is reportable and matches the compiled feature.
    #[test]
    fn status_is_reportable_single_string() {
        let s = status();
        assert!(s.starts_with("cutover="), "status starts with state: {s}");
        if feature_enabled() {
            assert!(s.contains("cutover=ON"), "default build: {s}");
            assert!(s.contains("feature=on"), "default build: {s}");
        } else {
            assert!(s.contains("cutover=OFF (default"), "stub build: {s}");
            assert!(s.contains("feature=off"), "stub build: {s}");
        }
    }
}