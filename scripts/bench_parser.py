#!/usr/bin/env python3
"""P3 benchmark: throughput of the Python original parser over the
recorded parity corpus. Run on the same host as
`cargo run --release --example bench_parser` and compare ns/op.

Usage: python3 scripts/bench_parser.py <orig-lshell-dir> [iterations]
"""
import sys
import time

sys.path.insert(0, sys.argv[1])

from lshell.parser import LshellParser  # noqa: E402

CORPUS = "corpus/parser_parity.jsonl"


def main() -> int:
    iters = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    with open(CORPUS, encoding="utf-8") as fh:
        lines = [
            __import__("json").loads(line)["line"]
            for line in fh
            if line.strip()
        ]

    parser = LshellParser()
    sink = 0
    start = time.perf_counter()
    for _ in range(iters):
        for line in lines:
            if parser.parse(line) is not None:
                sink += 1
    elapsed = time.perf_counter() - start
    total = iters * len(lines)
    print(
        f"original lshell 0.11.1 LshellParser.parse: {len(lines)} lines x "
        f"{iters} iters = {total} ops in {elapsed:.3f}s -> "
        f"{elapsed / total * 1e9:.1f} ns/op (sink {sink})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())