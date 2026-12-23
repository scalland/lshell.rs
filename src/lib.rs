//! `lshell.rs` — a pure-Rust port of lshell 0.11.1 (GPL-3.0-or-later).
//!
//! Module boundaries mirror upstream 1:1 (D-T4) so each unit is a replay seam
//! for the parity corpus harness. Every module is an empty stub at this phase;
//! later cards fill in only their own module file.

pub mod config {
    pub mod parse;
    pub mod resolve;
}
pub mod parser;
pub mod authorizer;
pub mod executor;
pub mod builtins;
pub mod shellcmd;
pub mod audit;
pub mod variables;
pub mod flag;

/// Entry point shared by the binary and the parity harness.
///
/// Prints the version banner and returns the process exit status.
/// No behaviour beyond the version print until the feature cards land.
pub fn run() -> i32 {
    println!("lshell.rs {}", env!("CARGO_PKG_VERSION"));
    0
}
