//! Parser fuzz target (card D7, D-T5).
//!
//! Drives `lshell_rs::parser::parse` with arbitrary bytes. The property
//! under test is the security-relevant one: no hostile command line may
//! panic the parser — a `Result` (accept or reject) is the only correct
//! outcome. `CommandAst::validate` (the flat token-count / token-length
//! boundary) is exercised on every accepted line as well.
//!
//! Time-boxed invocation (see fuzz/Cargo.toml):
//!
//!   cargo +nightly fuzz run parser -- -max_total_time=300

#![no_main]

use libfuzzer_sys::fuzz_target;
use lshell_rs::parser::parse;

fuzz_target!(|data: Vec<u8>| {
    // The parser takes `&str`; non-UTF-8 input can never reach it from
    // the shell either (the line arrives via the terminal), so skip.
    let Ok(line) = String::from_utf8(data) else {
        return;
    };

    if let Ok(ast) = parse(&line) {
        // Accepted lines must survive the upstream `validate_command`
        // boundary without panicking (20 flat tokens / 255-char cap).
        let _ = ast.validate();
    }
    // `Err(ParseError)` is a valid outcome; the target only fails if
    // parse() or validate() panics (libfuzzer/ASan turns that into a
    // finding).
});