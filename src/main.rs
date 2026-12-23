//! Thin binary entry point: the user-facing artifact `lshell.rs`.
//!
//! D-T6 (cutover flag): the ported interactive shell (`shellcmd::run_main`)
//! runs only when `flag::is_enabled()` — the `cutover` cargo feature AND
//! `LSHELL_CUTOVER` set. Default builds keep the phase-1 stub behaviour:
//! version banner, exit 0. The call site is compiled out entirely without
//! the feature, so merging this wiring changes nothing at runtime until
//! the CEO's cut-over.

fn main() {
    #[cfg(feature = "cutover")]
    if lshell_rs::flag::is_enabled() {
        std::process::exit(lshell_rs::shellcmd::run_main(
            std::env::args().skip(1).collect(),
        ));
    }
    std::process::exit(lshell_rs::run());
}
