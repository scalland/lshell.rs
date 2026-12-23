# P8 builtins parity report

Run: 20261223-141009-port-https-github-com-ghantoos · Card: P8 (port)
Original: pinned lshell 0.11.1 @ `eb1b1362` (`orig/lshell`), recorded on this
host (D-T5). Port: `src/builtins.rs` (this worktree).

## Replay

- Corpus: `corpus/builtins_parity.jsonl` — 38 cases, recorded from the
  Python original via `scripts/record_builtins_parity.py` (fresh subprocess
  per case, fd-level stdout/stderr capture, `<ROOT>`-tokenised sandboxes).
- Harness: `tests/builtins_parity.rs` — forked child per case (env isolation,
  fd capture), invokes the port's `dispatch`/`cmd_lpath`/`cmd_lsudo`/
  `check_background_jobs`, compares retcode, stdout, stderr, env-delta,
  oldpwd, log events, delegation markers and the remaining job table.

```text
$ cargo test --test builtins_parity
test replay_builtins_corpus ... ok
parity: 38/38 cases replay identically
```

**Result: 38/38 — parity pass, zero mismatches.**

## Coverage (and gaps)

Covered: every `builtins_list` command dispatched — `cd` ×9 (valid
relative/absolute, missing → errno 2 + the `lshell: {dir}: {strerror}` stdout
line, `-`, empty → `home_path`, quotes, `~`, glob-first-dir, the
leading-`*` no-glob quirk, cd-to-file ENOTDIR), `export` ×6 (valid set,
forbidden `LD_PRELOAD`/`PATH` → `log.critical`, `BASH_FUNC_%%`, bare,
no-equals, malformed-quote clean no-op), `source` ×3 (valid + forbidden lines
→ stderr, missing → stderr line, quoted path), `history` ×2 (numbered
`{i}:  {item}` print, write-fail WARN), `ls` (through the executor, sandbox
listing), `fg` ×4 (empty → `current: no such job`, invalid ID, out-of-range,
finished-job), `bg` (not supported), `jobs` ×3 (empty; one/two-running `+`/`-`
symbol rules), `clear` fall-through, `help`/`lshow`/`exit` delegation
boundary (+ exit marker); plus `cmd_lpath` ×2, `cmd_lsudo` ×2, and
`check_background_jobs` Done/Failed/interrupted-silent/Timed Out lines with
remaining-table state.

Gaps (recorded on the card): live-child `fg` resume — the SIGTSTP/Ctrl+Z
suspend handler, the SIGINT-during-wait 130 path and the bg timeout timers —
need the interactive signal wiring (shellcmd/executor cards); bg job creation
(the executor `&` branch) is not ported yet; `help`/`lshow`/`exit` method
bodies (`do_help`/`do_lshow`/`do_exit` incl. `disable_exit` and the
stopped-jobs warning) are shellcmd parity scope; `promptprint` internal state
is not corpus-compared; glob backslash escapes untested; `export =v`
(empty name) diverges cleanly — upstream lets the `ValueError` escape.

## Benchmark (port vs original)

200k ops each, same host; port = release build of
`examples/bench_builtins.rs`, original = `scripts/record_builtins_parity.py
--bench` (in-process `handle_builtin_command`):

| dispatch path | port (Rust) | original (Python) | ratio |
|---|---|---|---|
| `clear` (fall-through no-op) | 11.08M ops/s | 7.40M ops/s | 1.5× |
| `fg` empty-table message | 6.18M ops/s | 2.02M ops/s | 3.1× |
| `export` bare (shlex split) | 8.08M ops/s | 261K ops/s | 30.9× |
| `lshow` delegation boundary | 25.78M ops/s | 8.50M ops/s | 3.0× |

The port is faster on every measured dispatch path.

## Flag state

`src/builtins.rs` is **not** wired into `run()` (`src/lib.rs` still prints the
version banner only). Activation is gated on the crate's `cutover` feature
(`Cargo.toml [features] cutover`, default **OFF**) plus the `LSHELL_CUTOVER`
env check (`src/flag.rs`) — the D-T6 seam shared with the executor. Merging
this card changes nothing at runtime until the CEO's cut-over.