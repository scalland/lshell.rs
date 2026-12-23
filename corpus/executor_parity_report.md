# P7 executor parity replay report

Run: 20261223-141009-port-https-github-com-ghantoos · Card: P7 · Branch: tt/P7
Commit: aed101b · Date: 2026-12-23

## Corpus

`corpus/executor_parity.jsonl` — 13 cases recorded from the pinned Python
original (lshell 0.11.1, `orig/lshell` @ eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf)
via `scripts/record_executor_parity.py` on this host (D-T5 recording
environment). Recorded observable: `(retcode, stdout bytes, stderr bytes)` at
the process level.

## Replay

`cargo test --test executor_parity` — each case is forked with fds 1/2 on
pipes, run through `lshell_rs::executor::exec_cmd`, and compared to the
recorded expectation.

Result: **13/13 cases replay identically** (retcode, stdout, stderr all
byte-equal). Full suite green: 71 lib tests (incl. 11 executor unit tests) +
parity + existing suites, 0 failures. Warning-free build; clippy clean for
the touched files.

## Cases

| id | what it pins |
|---|---|
| echo-hello | basic exec, retcode 0 |
| exit-42 | exit-code propagation |
| false | retcode 1 |
| not-found | bash command-not-found → 127 + bash stderr line |
| stderr-passthrough | fd inheritance of stdout/stderr |
| timeout-1s-kills | command_timeout=1 → SIGKILL group, 124, exact stderr line |
| timeout-2s-message | timeout message byte format at a second value |
| timeout-not-exceeded | command under the deadline unaffected |
| max-processes-applied | setrlimit(RLIMIT_NPROC) visible in child /proc/self/limits |
| new-session | child runs in its own session (setsid) |
| bash-env-stripped | BASH_ENV removed from child env |
| env-stripped | ENV removed from child env |
| extra-env-merged | extra_env overlay on child env |

## Known gaps (recorded on the parity entry)

* Background (`&`) jobs and the Ctrl+Z/SIGCONT job table are out of this
  card's scope (builtins/shellcmd wiring cards).
* The sudo/su non-detached session path is unit-tested for argv shape only;
  the host has no passwordless sudo to record it.
* The ENOENT interpreter-missing branch cannot be triggered on this host
  (bash/sudo/su all exist; glibc execvpe falls back to a default search
  path); it is pinned by the `SHELL_MISSING_MESSAGE` byte test and the E2BIG
  sibling path (126 + upstream denial line).
* Signal-death negative retcode (Python `-signum`) is unit-tested only.
* The rlimit-inherit default case was excluded (host-dependent value).

## Benchmark

Port 2.31–2.36 ms/exec vs original 2.92 ms/exec (300× exec of `true`,
debug builds, same host).