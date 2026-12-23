//! P8 benchmark: builtin dispatch throughput, port side (parity gate).
//!
//! Measures the in-process dispatch of the parity corpus's hot builtins in
//! a release build. The original side is measured by the matching
//! `timeit` loop in `scripts/record_builtins_parity.py --bench` (same
//! operations, same host, D-T5). Run:
//!
//! ```text
//! cargo run --release --example bench_builtins
//! ```

use std::hint::black_box;
use std::io::sink;
use std::time::Instant;

use lshell_rs::builtins::{self, Conf, Context, Outputs};

fn bench(name: &str, iters: u64, mut f: impl FnMut()) {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "{name}: {iters} ops in {elapsed:.3}s → {:.0} ops/s",
        iters as f64 / elapsed
    );
}

fn main() {
    let iters = 200_000;

    // clear: the fall-through no-op (upstream's elif chain has no branch).
    bench("dispatch clear (fall-through no-op)", iters, || {
        let mut ctx = Context {
            conf: Conf::default(),
            ..Context::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let outcome = builtins::dispatch(
            "clear",
            "clear",
            "",
            &mut ctx,
            &mut Outputs {
                out: &mut out,
                err: &mut err,
            },
        );
        black_box(outcome);
    });

    // fg with an empty job table: the "current: no such job" message path.
    bench("dispatch fg (empty table, message path)", iters, || {
        let mut ctx = Context::default();
        let mut out = Vec::new();
        let mut err = sink();
        let outcome = builtins::dispatch(
            "fg",
            "fg",
            "",
            &mut ctx,
            &mut Outputs {
                out: &mut out,
                err: &mut err,
            },
        );
        black_box(outcome);
    });

    // export with no assignment: shlex split + len guard.
    bench("dispatch export (bare, shlex split)", iters, || {
        let mut ctx = Context::default();
        let mut out = Vec::new();
        let mut err = sink();
        let outcome = builtins::dispatch(
            "export",
            "export",
            "",
            &mut ctx,
            &mut Outputs {
                out: &mut out,
                err: &mut err,
            },
        );
        black_box(outcome);
    });

    // lshow: the delegation boundary (no shellcmd work here).
    bench("dispatch lshow (delegation boundary)", iters, || {
        let mut ctx = Context::default();
        let mut out = Vec::new();
        let mut err = sink();
        let outcome = builtins::dispatch(
            "lshow",
            "lshow",
            "",
            &mut ctx,
            &mut Outputs {
                out: &mut out,
                err: &mut err,
            },
        );
        black_box(outcome);
    });
}