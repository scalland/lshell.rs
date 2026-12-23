# P10 parity replay report — interactive restricted shell (journey corpus)

Run: `20261223-141009-port-https-github-com-ghantoos` · Card: **P10** (port track)
Date: 2026-12-23

## What was replayed

The recorded journey corpus `corpus/cases/journeys/` (5 cases, recorded by
`corpus/record_journeys.py` against the pinned Python original on this host)
was replayed against the **ported** interactive shell with
`scripts/replay_journeys.py`, using the recorder's exact transcript
convention (pexpect PTY session, literal `<user>:~$` prompt bytes
re-appended after each prompt match, raw-byte transcripts, child exit
status). The port runs behind the cutover flag (D-T6): the harness sets
`LSHELL_CUTOVER=1` and drives the `--features cutover` release build.

## Result: 5/5 cases passed, byte-for-byte

| case | transcript | exit status |
|---|---|---|
| journey-01-login-prompt | match | `terminated` (recorder convention) |
| journey-02-blocked-command | match | `0` |
| journey-03-path-denial | match | `0` |
| journey-04-limits | match | `1` |
| journey-05-exit | match | `0` |

Replay command: `cargo build --release --features cutover && python3
scripts/replay_journeys.py` → `replayed 5 case(s): 5 passed, 0 mismatched`.

## Mismatches found and fixed during replay (all re-replayed to green)

1. **`builtins::py_expanduser` returned `pw_name` instead of `pw_dir`**
   (`src/builtins.rs`) — `~user` expanded to the username, not the home
   directory. Fixed (one word). **Out-of-card file change**, flagged for
   the reviewer.
2. **`py_expanduser` passed a non-NUL-terminated `&str` slice to
   `getpwnam`** (`src/builtins.rs`) — the C call read past the slice end
   into heap garbage, so `~root` expansion failed non-deterministically
   (heap-layout dependent; this is why the bug looked HOME-path
   dependent). Fixed with `CString::new`. **Out-of-card file change.**
3. **Port-side (this card):** a denied path line was warned *and then
   executed*; `check_paths` now returns `Clean | Warned | Terminated` and
   a warned line does not execute (upstream `warn_count` → retcode 126,
   no exec).

## Coverage — what the corpus proves

The 5 recorded journeys cover, byte-for-byte: the intro banner, the
`<user>:~$` prompt, the strict-mode allow-list denial (`forbidden
command` + counted `warning: N violation(s) remaining`), the path denial
(`forbidden path: "/root/"` via `~root` expansion + home-only default
ACL), the warning-counter termination path (`--warning_counter 1`,
`session terminated: warning limit exceeded`, exit 1), and the clean
`exit` (exit 0) plus the login-prompt teardown.

## Known gaps (not covered by the corpus; recorded for the reviewer)

* `check_forbidden_chars` raw-line scan, `$(...)`/backquote recursion and
  `run_overssh` (SSH remote execution) are not ported in the loop (the
  parser/authorizer cards record the same gaps).
* Multi-segment lines are authorized as a whole and executed as one
  `bash -c` line — no per-segment `&&`/`||` short-circuit or pipeline
  authorization; `&` background runs in the foreground (executor card's
  job-table gap).
* Wildcard path tokens fail closed (no candidates → the raw token is
  warned) instead of glob-expanding (`std::glob` unstable, no glob crate
  pinned) — upstream expands; a recorded divergence for wildcard lines.
* Audit/JSON logging and `lshow` policy output are not ported (`lshow`
  prints nothing, retcode 0).
* Ctrl-C: the port ignores SIGINT (session survives, no re-prompt
  newline); upstream catches `KeyboardInterrupt`, prints `\n` and
  re-prompts. The corpus does not exercise it.
* The `timer` limit is enforced by a wall-clock thread (upstream SIGALRM
  raises in the main thread): same expiry bytes (`\nTime is up.`, exit
  0), different interruption mechanics.
* `[grp:*]` sections are not consulted (nix `user` feature off; the
  group list is empty) — recorded gap.
* The card names **rustyline** for the interactive loop; the loop ships
  a cooked-mode reader instead because rustyline's raw-mode rendering
  (bracketed-paste/sync-output escapes, line-clear, cursor moves) cannot
  reproduce the recorded corpus byte-for-byte. The rustyline seam stays
  available if the CEO accepts escape-sequence drift. Flagged for the
  reviewer.
* `orig/lshell` currently sits at the manifest's `master_head_ref`
  (05fad5b), not the porting tag (eb1b1362); the corpus itself was
  recorded against the pinned source per the manifest.

## Behind the flag (D-T6 / G4)

`src/main.rs` consults `flag::is_enabled()` (compile-time `cutover`
feature **and** `LSHELL_CUTOVER` env). The call site is compiled out
without the feature; `src/shellcmd.rs` is `#![cfg(feature = "cutover")]`
at file level, so default builds contain no session code at all.
Verified: default build (env set) → phase-1 stub `lshell.rs 0.11.1`,
exit 0; cutover build (env unset) → stub, exit 0; cutover build (env
set) → interactive session.

## Benchmark (time-to-first-prompt over a PTY, n=12, this host)

| build | mean | median | min | max |
|---|---|---|---|---|
| port (cutover release) | 3.7 ms | 3.5 ms | 3.2 ms | 5.2 ms |
| original (python 3.12.3) | 59.1 ms | 59.3 ms | 52.0 ms | 65.4 ms |

Speedup (mean): **15.8x**. Reproduce: `python3
scripts/bench_journeys.py --runs 12`.

## Build/test/clippy status

`cargo build`, `cargo test` (167 passed), `cargo clippy --all-targets`
— warning-free, default build. Same with `--features cutover`: 175
passed, warning-free. The two `src/builtins.rs` fixes come with a new regression
test (`builtins::tests::expanduser_known_user_returns_home_dir`), which
asserts the passwd home directory for a known user (the old suite only
covered the `$HOME` branch and the unknown-user branch — that is how the
bug slipped through).