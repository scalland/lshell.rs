//! P3 benchmark: throughput of the ported parser over the recorded
//! parity corpus. Run with `cargo run --release --example bench_parser`;
//! pair the numbers with `scripts/bench_parser.py` (the Python original).

use std::time::Instant;

fn main() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/parser_parity.jsonl");
    let contents = std::fs::read_to_string(path).expect("read corpus");
    let lines: Vec<String> = contents
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            // Cheap JSON string-field extract for the "line" key; the
            // corpus is written by scripts/record_parser_corpus.py with
            // json.dumps, so escapes are the only thing to undo.
            let start = l.find("\"line\": ").expect("line field") + "\"line\": ".len();
            let rest = &l[start..];
            let mut s = String::new();
            let mut chars = rest.chars();
            expect_quote(&mut chars);
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => match chars.next() {
                        Some('n') => s.push('\n'),
                        Some('t') => s.push('\t'),
                        Some('r') => s.push('\r'),
                        Some(c) => s.push(c),
                        None => break,
                    },
                    Some(c) => s.push(c),
                    None => break,
                }
            }
            s
        })
        .collect();

    let iters: u32 = 200_000;
    let mut sink = 0usize;
    let start = Instant::now();
    for _ in 0..iters {
        for line in &lines {
            if lshell_rs::parser::parse(line).is_ok() {
                sink += 1;
            }
        }
    }
    let elapsed = start.elapsed();
    let total = iters as u64 * lines.len() as u64;
    println!(
        "port lshell_rs::parser::parse: {} lines x {} iters = {} ops in {:.3?} -> {:.1} ns/op (sink {sink})",
        lines.len(),
        iters,
        total,
        elapsed,
        elapsed.as_nanos() as f64 / total as f64
    );
}

fn expect_quote(chars: &mut std::str::Chars) {
    // Advance to the opening quote of the value.
    let mut c = chars.next();
    while let Some(ch) = c {
        if ch == '"' {
            return;
        }
        c = chars.next();
    }
}