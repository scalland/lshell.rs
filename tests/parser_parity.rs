//! P3 parity replay harness: replays the recorded corpus
//! (`corpus/parser_parity.jsonl`, recorded from the pinned Python
//! original lshell 0.11.1 via `scripts/record_parser_corpus.py`) against
//! the ported `lshell_rs::parser::parse`.
//!
//! Parity key: parse acceptance — the port's `Ok`/`Err` must match the
//! original's non-`None`/`None` outcome on every recorded case. Token
//! text and `validate_command` are reference data only (the port
//! tokenizes with the `shlex` crate per card P3; the upstream grammar
//! keeps raw `Word` tokens and counts nested groups in validation) —
//! both deviations are recorded in the card's coverage notes.
//!
//! Run: `cargo test --test parser_parity` (report is printed to stdout).

use std::fmt::Write as _;

fn field_str(row: &serde_json::Value, key: &str) -> Option<String> {
    row.get(key)
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

#[test]
fn replay_parser_corpus() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/parser_parity.jsonl");
    let contents = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("cannot read corpus {path}: {e}"));

    let mut cases = 0usize;
    let mut passed = 0usize;
    let mut mismatches: Vec<String> = Vec::new();
    let mut report = String::new();

    for (lineno, line) in contents.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("corpus line {} is not JSON: {e}", lineno + 1));
        let input = field_str(&row, "line").expect("corpus row without 'line'");
        let original_parses = row
            .get("parses")
            .and_then(|v| v.as_bool())
            .expect("corpus row without boolean 'parses'");

        cases += 1;
        let port_result = lshell_rs::parser::parse(&input);
        let port_parses = port_result.is_ok();
        if port_parses == original_parses {
            passed += 1;
        } else {
            mismatches.push(format!(
                "line {:?}: original {:?} vs port {:?}",
                input,
                if original_parses { "Ok" } else { "Err" },
                port_result.err().map(|e| e.to_string())
            ));
        }
        let _ = writeln!(
            report,
            "{:>3} {:?} -> original={} port={}",
            cases,
            input,
            if original_parses { "OK" } else { "ERR" },
            if port_parses { "OK" } else { "ERR" },
        );
    }

    println!("== P3 parser parity replay report ==");
    println!("{report}");
    println!("cases={cases} passed={passed} mismatches={}", mismatches.len());
    for m in &mismatches {
        println!("MISMATCH {m}");
    }
    assert!(cases > 0, "corpus recorded no cases");
    assert!(
        mismatches.is_empty(),
        "{} parity mismatch(es):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}