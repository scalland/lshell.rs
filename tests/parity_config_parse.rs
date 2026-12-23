//! Parity harness (card P2): replays the config-parsing corpus through the
//! Rust port and diffs every output against the expected files recorded from
//! the ORIGINAL by `scripts/record_config_parity.py` (Python 3.12
//! configparser — the parser lshell 0.11.1 uses to load lshell.conf).
//!
//! Canonical rendering (shared with the recorder):
//!   OK line, then `S\t<section>`, `I\t<key>\t<value>` per item (with
//!   upstream `items()` semantics: [DEFAULT] entries merged into every
//!   section), then `D\t<key>\t<value>` per default; or
//!   `ERR\t<kind>` + `M\t<message>`.
//!   Escaping: `\` -> `\\`, newline -> `\n`, tab -> `\t`.
//!
//! Run: cargo test --test parity_config_parse

use std::fs;
use std::path::Path;

use lshell_rs::config::parse::{self, ParseErrorKind, RawConfig};

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
}

fn render(config: &RawConfig) -> String {
    let mut out = String::from("OK\n");
    let defaults = config.defaults();
    for section in config.sections() {
        out.push_str(&format!("S\t{}\n", esc(section.name())));
        // Upstream `parser.items(section)`: defaults first (their order),
        // section values winning on key collision, then section-only keys.
        for d in defaults {
            let value = section
                .get(d.key())
                .unwrap_or_else(|| d.value());
            out.push_str(&format!("I\t{}\t{}\n", esc(d.key()), esc(&value)));
        }
        for item in section.items() {
            if !defaults.iter().any(|d| d.key() == item.key()) {
                out.push_str(&format!(
                    "I\t{}\t{}\n",
                    esc(item.key()),
                    esc(&item.value())
                ));
            }
        }
    }
    for d in defaults {
        out.push_str(&format!("D\t{}\t{}\n", esc(d.key()), esc(&d.value())));
    }
    out
}

fn kind_name(kind: ParseErrorKind) -> &'static str {
    match kind {
        ParseErrorKind::MissingSectionHeader => "MissingSectionHeader",
        ParseErrorKind::DuplicateSection => "DuplicateSection",
        ParseErrorKind::DuplicateOption => "DuplicateOption",
        ParseErrorKind::Parsing => "Parsing",
    }
}

#[test]
fn replay_corpus_against_recorded_original() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases = root.join("corpus/config_parse/cases");
    let expected = root.join("corpus/config_parse/expected");

    let mut names: Vec<String> = fs::read_dir(&cases)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", cases.display()))
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".conf"))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "corpus is empty");

    let mut checked = 0;
    let mut failures = Vec::new();
    for name in names {
        let stem = name.trim_end_matches(".conf");
        let input = fs::read_to_string(cases.join(&name))
            .unwrap_or_else(|e| panic!("cannot read case {name}: {e}"));
        let expected_path = expected.join(format!("{stem}.out"));
        let want = fs::read_to_string(&expected_path).unwrap_or_else(|e| {
            panic!("missing recorded expectation for {stem}: {e}")
        });

        let got = match parse::parse_config(&name, &input) {
            Ok(config) => render(&config),
            Err(err) => format!(
                "ERR\t{}\nM\t{}\n",
                kind_name(err.kind()),
                esc(err.message())
            ),
        };
        if got != want {
            failures.push(format!(
                "--- {stem} ---\noriginal:\n{want}port:\n{got}"
            ));
        }
        checked += 1;
    }
    assert!(
        failures.is_empty(),
        "{} parity mismatches out of {checked} cases:\n{}",
        failures.len(),
        failures.join("\n\n")
    );
    eprintln!("parity: {checked}/{checked} cases match the original");
}

/// Throughput probe for the benchmark gate: replays the whole corpus many
/// times through the port and reports parses/sec (release profile).
#[test]
fn bench_replay_throughput() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases = root.join("corpus/config_parse/cases");
    let mut inputs: Vec<(String, String)> = fs::read_dir(&cases)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let name = e.file_name().into_string().unwrap();
            (name.clone(), fs::read_to_string(e.path()).unwrap())
        })
        .collect();
    inputs.sort();

    let rounds = 200u32;
    let start = std::time::Instant::now();
    let mut sink = 0usize;
    for _ in 0..rounds {
        for (name, text) in &inputs {
            if let Ok(config) = parse::parse_config(name, text) {
                sink += config.sections().len();
            }
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let total = rounds as usize * inputs.len();
    eprintln!(
        "bench: {total} parses in {elapsed:.3}s ({:.0} parses/sec, sink={sink})",
        total as f64 / elapsed
    );
}