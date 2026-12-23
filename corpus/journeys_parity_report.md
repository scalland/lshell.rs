# P10 parity replay report — interactive restricted shell (journey corpus)

Run: `20261223-141009-port-https-github-com-ghantoos` · Card: **P10** (port track)
Date: 2026-12-23 · **Rework round 3** (Ctrl-C + wildcard-path majors resolved)

## What was replayed

The recorded journey corpus `corpus/cases/journeys/` (6 cases, recorded by
`corpus/record_journeys.py` against the pinned Python original on this host)
was replayed against the **ported** interactive shell with
`scripts/replay_journeys.py`, using the recorder's exact transcript
convention (pexpect PTY session, literal `<user>:~$` prompt bytes
re-appended after each prompt match, raw-byte transcripts, child exit
status). The port runs behind the cutover flag (D-T6): the harness sets
`LSHELL_CUTOVER=1` and drives the `--features cutover` release build.

## Result: 6/6 cases passed, byte-for-byte

| case | transcript | exit status |
|---|---|---|
| journey-01-login-prompt | match | `terminated` (recorder convention) |
| journey-02-blocked-command | match | `0` |
| journey-03-path-denial | match | `0` |
| journey-04-limits | match | `1` |
| journey-05-exit | match | `0` |
| journey-06-ctrl-c (new) | match | `0` |

Replay command: `cargo build --release --features cutover && python3
scripts/replay_journeys.py` → `replayed 6 case(s): 6 passed, 0 mismatched`.

The five round-1 cases re-recorded byte-identically (no diff in the
existing `.out`/`.exit` files); journey-06 is new.

## Rework round 3 — the two scope-drift majors, resolved

1. **Ctrl-C (major, now fixed + recorded).** The port installed `SIG_IGN`
   for SIGINT; upstream `cmdloop` catches `KeyboardInterrupt`, writes
   `\n` and re-prompts. The port now installs a real SIGINT handler that
   latches an atomic flag (async-signal-safe); `read_line` is a raw
   `read(2)` loop that surfaces the interrupt on EINTR, and `step()`
   emits the newline + re-prompt — upstream's exact branch. New journey
   case `journey-06-ctrl-c` exercises it byte-for-byte (raw `\x03` send,
   prompt → `\r\n` → re-prompt → a working command → clean exit).
   A tty-side parity detail fell out of recording it: upstream runs under
   GNU readline (ECHO off — readline echoes the line itself), so Ctrl-C
   is never echoed. The port reads cooked, so on a tty stdin it turns
   ECHO off too and echoes each input byte itself as it reads it (the
   readline equivalent); signal characters are consumed by ISIG before
   the port sees them, so they are never echoed. Verified against the
   recorded transcript: the port's Ctrl-C bytes are identical to
   upstream's.
2. **Wildcard path tokens (major, now fixed).** The port fail-closed glob
   patterns (raw token warned, no execution); upstream glob-expands and
   authorizes every match. `src/shellcmd.rs` now ports
   `sec.expand_shell_wildcards` faithfully: `~`/`$var` expansion, brace
   expansion with the 256 fan-out limit (malformed → fail closed), the
   unescaped-extglob fail-closed check, a CPython-`glob`-semantics
   `iglob` (recursive `**`, hidden-file rules, per-component fnmatch with
   `!`-negation and `^`-literal as in `fnmatch`), realpath dedupe, and
   the 4096-match fan-out limit. Unit tests cover brace expansion,
   extglob detection, fnmatch component semantics, `posixpath.split`,
   an end-to-end tempdir fixture, and `**` recursion.

## Mismatches found and fixed during replay (round 1, all re-replayed to green)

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

The 6 recorded journeys cover, byte-for-byte: the intro banner, the
`<user>:~$` prompt, the strict-mode allow-list denial (`forbidden
command` + counted `warning: N violation(s) remaining`), the path denial
(`forbidden path: "/root/"` via `~root` expansion + home-only default
ACL), the warning-counter termination path (`--warning_counter 1`,
`session terminated: warning limit exceeded`, exit 1), the clean
`exit` (exit 0) plus the login-prompt teardown, and the Ctrl-C
survival path (newline + re-prompt, session alive, subsequent command
runs, clean exit).

## Known gaps (not covered by the corpus; recorded for the reviewer)

* `check_forbidden_chars` raw-line scan, `$(...)`/backquote recursion and
  `run_overssh` (SSH remote execution) are not ported in the loop (the
  parser/authorizer cards record the same gaps).
* Multi-segment lines are authorized as a whole and executed as one
  `bash -c` line — no per-segment `&&`/`||` short-circuit or pipeline
  authorization; `&` background runs in the foreground (executor card's
  job-table gap).
* Ctrl-C while an external command is running is not replayed: the
  port's handler is process-wide (the exec'd child resets it to default,
  so the child dies on SIGINT as upstream's does), but the Python
  side's KeyboardInterrupt-during-subprocess behaviour has no recorded
  case.
* Audit/JSON logging and `lshow` policy output are not ported (`lshow`
  prints nothing, retcode 0).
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
  reviewer. With ECHO off + port-side echo, interactive typing echoes
  the line after Enter rather than key-by-key (readline echoes as you
  type); the recorded burst-input transcripts are byte-identical.
* `fnmatch` POSIX character classes (`[[:alpha:]]`) are not expanded as
  classes in the ported set matcher (fnmatch itself does not expand
  them either — they are literal set members); `**` recursion, `!`
  negation and ranges are ported.

## Behind the flag (D-T6 / G4)

`src/main.rs` consults `flag::is_enabled()` (compile-time `cutover`
feature **and** `LSHELL_CUTOVER` env). The call site is compiled out
without the feature; `src/shellcmd.rs` is `#![cfg(feature = "cutover")]`
at file level, so default builds contain no session code at all.
Verified: default build (env set) → phase-1 stub `lshell.rs 0.11.1`,
exit 0; cutover build (env unset) → stub, exit 0; cutover build (env
set) → interactive session.

## Benchmark (time-to-first-prompt over a PTY, n=12, this host; re-run
after the rework)

| build | mean | median | min | max |
|---|---|---|---|---|
| port (cutover release) | 3.5 ms | 3.6 ms | 3.2 ms | 3.8 ms |
| original (python 3.12.3) | 58.1 ms | 57.9 ms | 53.9 ms | 62.0 ms |

Speedup (mean): **16.6x**. Reproduce: `python3
scripts/bench_journeys.py --runs 12`.

## Build/test/clippy status

`cargo build`, `cargo test` (182 lib tests, all integration suites
green), `cargo clippy --all-targets` — warning-free, default build.
Same with `--features cutover`: 182 passed, warning-free. The two
`src/builtins.rs` fixes come with a new regression test
(`builtins::tests::expanduser_known_user_returns_home_dir`), which
asserts the passwd home directory for a known user (the old suite only
covered the `$HOME` branch and the unknown-user branch — that is how the
bug slipped through). The rework adds unit tests for brace expansion,
extglob detection, fnmatch component semantics, `posixpath.split`,
end-to-end wildcard expansion over a tempdir fixture, and `**`
recursion.
