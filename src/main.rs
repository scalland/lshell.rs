//! Thin binary entry point: the user-facing artifact `lshell.rs`.
//!
//! D-T6 cut-over (CEO decision 2026-12-24, board `cutover switch`): the
//! ported interactive shell (`shellcmd::run_main`) is the default build —
//! the `cutover` cargo feature is a *default* feature (see Cargo.toml),
//! and the former `LSHELL_CUTOVER` env requirement was dropped. The
//! kill switch is `cargo build --no-default-features`, which restores the
//! phase-1 stub behaviour (version banner, exit 0) via the cfg block
//! below; a dedicated flag-removal card is scheduled post-stabilisation.

fn main() {
    #[cfg(feature = "cutover")]
    {
        std::process::exit(lshell_rs::shellcmd::run_main(
            std::env::args().skip(1).collect(),
        ));
    }
    #[cfg(not(feature = "cutover"))]
    {
        std::process::exit(lshell_rs::run());
    }
}