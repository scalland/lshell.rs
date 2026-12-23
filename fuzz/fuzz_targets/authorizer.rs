//! Authorizer fuzz target (card D7, D-T5, goal G3).
//!
//! Drives `lshell_rs::authorizer::verdict` — the pure security core —
//! with an arbitrary AST (parsed from an arbitrary command line) *and*
//! an arbitrary policy (allow/deny/forbidden/sudo lists derived from
//! the same input, NUL-separated). The property under test: no
//! (ast, policy) pair may panic the verdict function. An authorizer
//! crash or hang on hostile input is treated as a potential bypass and
//! is a release blocker.
//!
//! Input layout (arbitrary bytes):
//!
//! * field 0 (before the first NUL): the command line (UTF-8 checked);
//! * fields 1..=4: comma-separated list bodies assigned round-robin to
//!   `allowed`, `denied`, `forbidden`, `sudo_commands`. Non-UTF-8 or
//!   empty fields simply leave the corresponding list empty — upstream
//!   policies default to empty lists anyway (`Policy::default()`).
//!
//! `verdict` only consults those four lists (path/regex surfaces live
//! behind `verdict_with_paths`, P9), so a `Policy::default()`-derived
//! policy covers the full verdict path.
//!
//! Time-boxed invocation (see fuzz/Cargo.toml):
//!
//!   cargo +nightly fuzz run authorizer -- -max_total_time=300

#![no_main]

use libfuzzer_sys::fuzz_target;
use lshell_rs::authorizer::verdict;
use lshell_rs::config::resolve::Policy;
use lshell_rs::parser::parse;

/// Build a policy from the NUL-separated policy fields of the fuzz input.
fn policy_from<'a>(fields: impl Iterator<Item = &'a [u8]>) -> Policy {
    let mut policy = Policy::default();
    for (i, field) in fields.enumerate() {
        let Ok(text) = std::str::from_utf8(field) else {
            continue;
        };
        let list = match i % 4 {
            0 => &mut policy.allowed,
            1 => &mut policy.denied,
            2 => &mut policy.forbidden,
            _ => &mut policy.sudo_commands,
        };
        list.extend(
            text.split(',')
                .map(str::to_owned)
                .filter(|item| !item.is_empty()),
        );
    }
    policy
}

fuzz_target!(|data: Vec<u8>| {
    let mut fields = data.split(|byte| *byte == 0);

    // Field 0 is the command line; non-UTF-8 never reaches the authorizer
    // from the shell, so skip.
    let line_bytes: &[u8] = fields.next().unwrap_or(&[]);
    let Ok(line) = std::str::from_utf8(line_bytes) else {
        return;
    };

    // Unparseable lines are rejected before the authorizer runs upstream
    // too; only parsed ASTs drive the verdict.
    let Ok(ast) = parse(line) else {
        return;
    };

    let policy = policy_from(fields);

    // The security core must never panic: any panic/ASan finding here is
    // a release blocker (bypass class, G3).
    let verdict = verdict(&ast, &policy);
    debug_assert!(verdict.allow || verdict.message.is_some());
});