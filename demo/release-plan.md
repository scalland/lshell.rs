# Release plan — lshell.rs port (run 20261223-141009)

Integration branch: `tech-team/20261223-141009-port-https-github-com-ghantoos`
Port source: upstream lshell 0.11.1, tag `0.11.1`, commit `eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf` (pinned, `corpus/manifest.toml`).
License: GPL-3.0-or-later (derivative of GPL upstream, D-T2).

---

## Phase 1 — Skeleton crate builds warning-free with module stubs; upstream 0.11.1 pinned and corpus manifest recorded

### What this release adds
- Crate `lshell_rs` v0.11.1: lib + bin, binary artifact renamed to `lshell.rs` by the
  documented build step; module stubs mirroring upstream 1:1 (`parser`, `authorizer`,
  `executor`, `builtins`, `shellcmd`, `audit`, `variables`, `config::{parse,resolve}`,
  `flag`). No behaviour beyond a version banner (`lshell.rs 0.11.1`, exit 0).
- Pinned dependencies per D-T3 (shlex 2.0.1, rustyline 19.0.0, nix 0.32.0, regex 1.13.2,
  tracing 0.1, tracing-subscriber 0.3), `Cargo.lock` committed, toolchain pinned
  (`rust-toolchain.toml`).
- Upstream source pinned at `orig/lshell` (tag 0.11.1) via `scripts/pin_upstream.sh`;
  parity corpus manifest recorded in `corpus/manifest.toml` (porting commit, recording
  environment, license authority, corpus exclusions: `hardeninit`, `systemsetup`).
- Feature flag `cutover` declared in `Cargo.toml`, **off by default** (D-T6).
- Verified at release-readiness: `cargo build --locked` and `cargo build --locked
  --features cutover` both succeed; release artifact `target/release/lshell.rs` (446064 B,
  integration build by test-lead at commit 710872f) runs and prints only the version
  banner — the flag-off state. No setuid/setgid/capability/privilege machinery anywhere
  in `src/`; the binary runs as the invoking user (least privilege).

### How to deploy without releasing (flag off)
The flag state is asserted here: **`cutover` is OFF in the default build.** Nothing to
deploy yet — the crate is a skeleton; the default build/run exhibits flag-off behaviour
(version banner only, exit 0). Deployment of any behaviour happens only when the gated
modules land (phases 3–5) and the CEO chooses cut-over (`cutover switch|hold`). Until
then the binary must not be installed as a login shell.

### Canary / blue-green steps (two-slot entry-point swap)
No Kubernetes/service mesh here — the delivery unit is a shell binary swapped into
`/etc/passwd`/ssh forced-command position. Two-slot plan:

1. **Slot A (current, safe):** system `lshell` (Python original, tag 0.11.1) stays the
   login shell for every user. This slot is never touched before CEO cut-over.
2. **Canary (one account, after cut-over is approved):**
   - Install `target/release/lshell.rs` to `/usr/local/bin/lshell.rs` (mode 0755, owned
     root, no setuid).
   - Point exactly one canary account's login shell (or ssh forced-command) at
     `lshell.rs` via the `cutover` env/feature path.
   - Observe the canary session: parity behaviour, audit log lines (format check), no
     crashes, startup latency (hyperfine record < 100 ms).
3. **Blue-green cutover:** rename original entry `lshell` → `lshell.orig` (keep in
   place), symlink/copy `lshell.rs` into the `lshell` slot; green = new binary serving.
   Never switch the root/admin or production service accounts before the canary passes.
4. **Rollback (automatic trigger or manual):** swap the slots back — restore
   `lshell.orig` to the `lshell` entry (or repoint the canary account). Rollback is a
   single rename; the original binary is never deleted. No data migration exists, so
   rollback is instantaneous.

### SLO checks that trigger rollback
- Any audit-log format divergence from the recorded original during the canary →
  rollback (parity is a release blocker; security sensitivity HIGH).
- Any panic, crash, or clean-exit violation on the canary → rollback.
- Startup/prompt latency p95 > 100 ms or > recorded Python lshell mean → rollback and
  re-profile (Q24 budget).
- Any command-filtering verdict mismatch (allow/deny) on the canary → immediate
  rollback; this is a security failure, not a UX bug.

### Dashboards / alerts to watch
- None yet: this is a CLI binary with no service surface (no metrics/tracing endpoints,
  per matrix Q27 decision). Watch instead: canary session transcripts, `lshell.rs`
  exit codes, audit log lines (byte-diff against the recorded original), and hyperfine
  startup results. Add real dashboards only if a service surface ever appears.

### Flag-removal follow-up
- Card noted (post-cut-over): remove the `cutover` feature gate and the flag env check
  once the CEO has decided `cutover switch`, making the Rust binary the unconditional
  behaviour. Until that card ships, the kill switch is simply "keep the flag off" /
  swap the two-slot entry back to `lshell.orig`.

### Release-stage gate verification (this phase)
- **Q25 deploy-release-decoupling — pass.** `cutover` feature exists in `Cargo.toml`,
  off by default; default build and `--features cutover` build both compile; default run
  exhibits flag-off behaviour; kill switch = keep flag; removal card noted above.
- **Q26 progressive-delivery — pass.** Two-slot swap runbook above; no real login shell
  switches before CEO cut-over; rollback = swap back (single rename).
- **Q27 observability — fail (gap).** `src/audit.rs` is a stub; no audit/JSON log lines
  are produced yet, so the required evidence (lshell.rs sample audit lines diffed
  against the original) cannot exist until the audit module is ported (phase 3/5).
- **Q15 infra-runtime-defenses — N/A per matrix.** No infrastructure, service, or
  deployment config for a CLI binary; least-privilege posture verified in code (no
  setuid/root machinery; runs as invoking user).

---

## Phase 2 — First pure modules and the agreed Policy interface ported with unit tests; upstream oracle suite green

### What this release adds
- **Parser port (P3)** and **audit-logging port (P4)** merged on the integration
  branch: `src/parser.rs` (pure command-line → token/AST port, shlex-semantics) and
  `src/audit.rs` (byte-for-byte port of upstream `EcsJsonFormatter` / ECS-aligned
  JSON audit lines — Python `json.dumps(sort_keys=True, ensure_ascii=True)`
  escaping, millisecond UTC ISO8601 timestamps, exact field set and truthiness
  omissions).
- Upstream oracle: the pinned lshell 0.11.1 pytest suite runs green in a
  project-local venv (400 green; 3 home-dir gaps adjudicated per E1 Option A) —
  the corpus oracle, not just a test bank (D-T5).
- Audit side-effecting emission (append to `logpath`) is **compiled out of default
  builds**; it exists only under `--features cutover` (D-T6 behind-flag). The pure
  formatter is always compiled so parity tests need no flags.
- Integration build reused: `target/release/lshell.rs` (test-lead build at commit
  `d9a527b`, 447872 B) — runs, prints only `lshell.rs 0.11.1`, exit 0.

### How to deploy without releasing (flag off)
Flag state asserted for this phase: **`cutover` remains OFF in the default build.**
Verified: `cargo build --locked` and `cargo build --locked --features cutover` both
compile; the default artifact exhibits flag-off behaviour (version banner only,
exit 0) and the default build never touches the filesystem for audit emission
(unit test `emit_respects_disabled_flag`: no log file created even with an enabled
conf). Nothing here is deployable as a login shell — the interactive loop
(`shellcmd`), config resolution, authorizer and executor land in phases 3–4, and
the binary must not be installed as a login shell before the CEO's `cutover`
decision (`cutover switch|hold`).

### Canary / blue-green steps (two-slot entry-point swap)
Unchanged from Phase 1 and re-confirmed for this phase: Slot A (the Python
original `lshell`, tag 0.11.1) stays the login shell for every user and is never
touched before CEO cut-over. Post-approval only: install `target/release/lshell.rs`
to `/usr/local/bin/lshell.rs` (0755, root-owned, no setuid), point exactly one
canary account at it, observe parity/audit/latency, then blue-green swap the
`lshell` entry (rename original → `lshell.orig`, symlink the new binary). Rollback
is a single rename back; the original is never deleted. No real login shell
switches before CEO cut-over.

### SLO checks that trigger rollback
Same canary triggers as Phase 1, all still binding:
- Any audit-log line diverging from the pinned original's format → rollback
  (parity is a release blocker; security sensitivity HIGH).
- Any panic/crash or clean-exit violation on the canary → rollback.
- Startup/prompt latency p95 > 100 ms or worse than recorded Python lshell mean
  → rollback and re-profile (Q24 budget).
- Any allow/deny verdict mismatch → immediate rollback (security failure).

### Dashboards / alerts to watch
None — CLI binary, no service surface, no metrics/tracing endpoints (per
decisions.md). Watch instead: canary session transcripts, exit codes, audit log
lines byte-diffed against the recorded original, and hyperfine startup results.
The operational `tracing`/`tracing-subscriber` JSON stack is a follow-on card
(D10) with the phase-5 tracing goal; upstream's audit format stays byte-for-byte
(parity beats prettiness).

### Flag-removal follow-up
Card noted (post-cut-over), unchanged: remove the `cutover` feature gate and env
check once the CEO decides `cutover switch`. Until then the kill switch is "keep
the flag off" / swap the two-slot entry back to `lshell.orig`.

### Release-stage gate verification (this phase)
- **Q25 deploy-release-decoupling — pass.** Feature exists, OFF by default; both
  build configurations compile; default run is banner-only; emission test-gated;
  kill switch and removal card documented above.
- **Q26 progressive-delivery — pass.** Two-slot swap runbook above; rollback =
  single rename; no real login shell switches before CEO cut-over.
- **Q27 observability — pass.** Byte-parity evidence: live diff of the pinned
  original Python formatter (`EcsJsonFormatter` via `log_command_event`, timestamp
  pinned) against the `lshell.rs` formatter output = **IDENTICAL** canonical
  command-authorization line; audit unit suites green in both flag states
  (14/14 default, 15/15 cutover incl. live-emission byte test); no
  metrics/tracing endpoints (CLI binary). Evidence:
  `demo/phase2-release-evidence.txt`.
- **Q15 infra-runtime-defenses — N/A per matrix.** No service, network surface, or
  deployment config exists for this CLI binary; least-privilege in the delivery
  artifact re-verified: `target/release/lshell.rs` mode 0775, **no setuid/setgid
  bits**, runs as the invoking user, no root/privilege machinery in `src/`.

---

## Phase 3 — Config resolution, authorizer core, executor, builtins and the flag module ported; journey and edge-case corpora recorded against the original (after the oracle)

### What this release adds
- **Enforcement core merged on the integration branch** (HEAD 44e63e1):
  `src/config/parse.rs` + `src/config/resolve.rs` (lshell.conf parsing and
  upstream-identical resolution/precedence), `src/authorizer.rs` (pure verdict
  over parser tokens: allow/deny lists, path restrictions, forbidden commands,
  sudo privilege-escalation limit), `src/executor.rs` (fork/exec/setsid +
  upstream's own per-command and session time limits), `src/builtins.rs`,
  plus the completed two-half flag module `src/flag.rs` (compile-time
  `cutover` feature AND env `LSHELL_CUTOVER`; default builds can never be
  enabled). ~8.9k lines of ported, unit-tested code.
- Journey and edge-case corpora recorded against the pinned original
  (lshell 0.11.1, commit `eb1b1362`) after the upstream oracle; parity replay
  harness `tests/parity/run_corpus.sh` (Q3) green on the integration branch.
- Default binary behaviour is unchanged: banner-only, exit 0 — the interactive
  loop (`shellcmd`) lands in phase 4, so **no user-visible behaviour changes
  before CEO cut-over** even in a feature build.
- Build hand-off verified: recorded build at `aeff193`; HEAD adds only D13
  lint cleanup — rebuilt once, artifact byte-identical
  (`target/release/lshell.rs`, 457816 B, sha256 `0a2140d7…`).

### How to deploy without releasing (flag off)
Flag state asserted for this phase: **`cutover` remains OFF in the default
build.** Verified live: `cargo build --locked` and `cargo build --locked
--features cutover` both compile; the default artifact prints only
`lshell.rs 0.11.1` and exits 0; audit emission is compiled out of default
builds (`audit::tests::emit_respects_disabled_flag` passes — no log file
created); `flag::tests::enabled_requires_feature_and_env` proves a default
build can never be enabled by the environment. Kill switch = keep the flag
off (or rebuild without the feature). The binary must still not be installed
as a login shell before the CEO's `cutover` decision.

### Canary / blue-green steps (two-slot entry-point swap)
Unchanged from phases 1–2 and re-confirmed: Slot A (Python original `lshell`,
tag 0.11.1) stays the login shell for every user and is never touched before
CEO cut-over. Post-approval only: install `target/release/lshell.rs` to
`/usr/local/bin/lshell.rs` (0755, root-owned, no setuid), point exactly one
canary account at it, observe parity/audit/latency, then blue-green swap the
`lshell` entry (rename original → `lshell.orig`, symlink the new binary).
Rollback = single rename back; the original is never deleted.

### SLO checks that trigger rollback
Same canary triggers, all still binding:
- Any audit-log line diverging from the pinned original's byte format →
  rollback (parity is a release blocker; security sensitivity HIGH).
- Any allow/deny verdict mismatch → immediate rollback (security failure).
- Any panic/crash or clean-exit violation on hostile input → rollback.
- Startup/prompt latency p95 > 100 ms or worse than recorded Python lshell
  mean → rollback and re-profile (Q24 budget).

### Dashboards / alerts to watch
None — CLI binary, no service surface, no metrics/tracing endpoints
(decisions.md). Watch: canary session transcripts, exit codes, audit log
lines byte-diffed against the recorded original, and hyperfine startup
results. Operational `tracing` JSON stack is follow-on card D10 (phase 5).

### Flag-removal follow-up
Card noted (post-cut-over), unchanged: remove the `cutover` feature gate and
the `LSHELL_CUTOVER` env check once the CEO decides `cutover switch`. Until
then the kill switch is "keep the flag off" / swap the two-slot entry back to
`lshell.orig`.

### Release-stage gate verification (this phase)
- **Q25 deploy-release-decoupling — pass.** Feature + env gate exists, OFF by
  default and un-enable-able in default builds; both build configurations
  compile; default run is banner-only; emission test-gated; kill switch and
  removal card documented. Evidence: `demo/phase3-release-evidence.txt`.
- **Q26 progressive-delivery — pass.** Two-slot swap runbook above; rollback =
  single rename; no real login shell switches before CEO cut-over.
- **Q27 observability — pass.** Live diff (this phase): pinned original Python
  `EcsJsonFormatter` output vs port fixture line = **IDENTICAL** canonical
  command-authorization byte string; default lib suite 167/167 green,
  cutover audit suite 15/15 green incl. live-emission byte test; no
  metrics/tracing endpoints (CLI binary). Evidence:
  `demo/phase3-release-evidence.txt`.
- **Q15 infra-runtime-defenses — N/A per matrix.** No infrastructure, service
  or deployment config for this CLI binary; least-privilege posture verified
  in the artifact: mode 0775, no setuid/setgid bits, runs as the invoking
  user, no privilege machinery in `src/`.

---

## Phase 4 — Interactive restricted shell works end-to-end behind the flag; robustness suite proves no panics

### What this release adds
- **Interactive restricted shell (P10) merged on the integration branch**
  (HEAD `add2f71`): `src/shellcmd.rs` — the full session loop (INTRO banner,
  `<user>:~$` prompt, cooked-mode line reading, exit/quit/EOF, help, parse →
  verdict → path-check → builtin/executor wiring, counted warning counter
  with session termination, timer, history, Ctrl-C parity, faithful
  `expand_shell_wildcards`). File-level `#![cfg(feature = "cutover")]`:
  default builds contain no session code at all.
- **Robustness suite (D4)**: hostile input through config parse, parser and
  authorizer — zero panics, clean upstream-matching errors
  (`tests/robustness.rs`, 30 tests green).
- **Flag wiring (`main.rs`)**: `run_main` runs only when `flag::is_enabled()`
  (compile-time `cutover` feature AND env `LSHELL_CUTOVER`); the call site is
  compiled out entirely in default builds.
- Build hand-off verified: fresh default `cargo build --release` at HEAD
  reproduces the recorded artifact byte-for-byte (446488 B, sha256
  `6f6c13d3…`; see the digest-recorder observation in
  `demo/phase4-release-evidence.txt`).
- **Audit emission wired (D15, `06a9843`, merged `318eaa8`)**: the session
  loop now emits the upstream audit lines at the denial decision points with
  upstream's directory + `logfilename` + `loglevel>0` semantics
  (`logpath` is a log DIRECTORY; file `<logpath>/<logfilename|user>.log`,
  chmod 0660, OSError tolerated — checkconfig.py L247-295). Default build
  unchanged byte-for-byte (emission is cutover-gated). This closes the Q27
  gap found in the first release-readiness pass; re-verification evidence in
  `demo/phase4-release-evidence-q27-recheck.txt`.

### How to deploy without releasing (flag off)
Flag state asserted for this phase, verified live: **`cutover` is OFF in the
default build.** Default artifact runs banner-only (`lshell.rs 0.11.1`, exit
0) — and stays banner-only even with `LSHELL_CUTOVER` exported (a default
build can never be enabled). The cutover build requires BOTH halves:
feature-only still runs banner-only; only feature+env enters the interactive
loop. Kill switch = keep the flag off (unset the env var, or rebuild without
the feature). The binary must still not be installed as a login shell before
the CEO's `cutover` decision.

### Canary / blue-green steps (two-slot entry-point swap)
Unchanged from phases 1–3 and re-confirmed for this phase: Slot A (Python
original `lshell`, tag 0.11.1) stays the login shell for every user and is
never touched before CEO cut-over. Post-approval only: install
`target/release/lshell.rs` (cutover-feature build) to `/usr/local/bin/lshell.rs`
(0755, root-owned, no setuid), point exactly one canary account at it (with
`LSHELL_CUTOVER=1`), observe parity/audit/latency, then blue-green swap the
`lshell` entry (rename original → `lshell.orig`, symlink the new binary).
Rollback = single rename back; the original is never deleted. The Q27
canary stop condition from the first pass (audit log empty) is now closed:
the flag-on build emits audit lines (see gate verification below), but the
residual emit-point coverage gap in the Q27 note must be wired before any
canary session so the audit trail is complete.

### SLO checks that trigger rollback
Same canary triggers, all still binding:
- Any audit-log line diverging from the pinned original's byte format →
  rollback (parity is a release blocker; security sensitivity HIGH).
- Any allow/deny verdict mismatch → immediate rollback (security failure).
- Any panic/crash or clean-exit violation on hostile input → rollback.
- Startup/prompt latency p95 > 100 ms or worse than recorded Python lshell
  mean → rollback and re-profile (Q24 budget; recorded port time-to-prompt
  3.7 ms vs original 59.1 ms mean).

### Dashboards / alerts to watch
None — CLI binary, no service surface, no metrics/tracing endpoints
(decisions.md). Watch: canary session transcripts, exit codes, audit log
lines byte-diffed against the recorded original, hyperfine startup results.
The flag-on build now emits audit lines (Q27 re-verified below); still treat
"audit log empty during a canary denial" as a stop condition, not a pass.

### Flag-removal follow-up
Card noted (post-cut-over), unchanged: remove the `cutover` feature gate and
the `LSHELL_CUTOVER` env check once the CEO decides `cutover switch`. Until
then the kill switch is "keep the flag off" / swap the two-slot entry back to
`lshell.orig`.

### Release-stage gate verification (this phase)
- **Q25 deploy-release-decoupling — pass.** Feature + env gate exists and is
  OFF by default; live runs prove all four states (default±env, cutover±env);
  default build contains no session code; kill switch and removal card
  documented. Evidence: `demo/phase4-release-evidence.txt`.
- **Q26 progressive-delivery — pass.** Two-slot swap runbook above; rollback =
  single rename; no real login shell switches before CEO cut-over.
- **Q27 observability — pass (re-verified after D15, `318eaa8`).** The first
  pass at `add2f71` failed this gate (no audit lines at runtime; emission
  unwired; logpath semantics diverged). D15 wired emission into the session
  loop with upstream's directory + `logfilename` + `loglevel>0` semantics.
  Live side-by-side re-verification (pexpect PTY, `security_audit_json=1`,
  `loglevel=2`, denied `rm foo`): the port's critical
  `lshell: forbidden command: "rm"` ECS JSON line is **byte-identical** to
  the pinned original's line after dynamic-field normalisation; the log file
  lands at `<logpath>/<logfilename>.log` as upstream does. Cutover lib audit
  suite 22/22, audit_format corpus 6/6 green. No metrics/tracing endpoints
  (CLI binary, per decisions.md). Evidence:
  `demo/phase4-release-evidence-q27-recheck.txt`.
  **Residual gap (must-fix before canary, not a gate failure):** the port
  does not yet emit the original's other audit points — session-start
  `"Logged in"` (shellcmd.py:60), warning-counter `"lshell: user warned,
  counter: N"` (sec.py:85), and the host-dependent noexec containment
  lines. Wire before any canary so the audit trail is complete (folds into
  D10, phase 5).
- **Q15 infra-runtime-defenses — N/A per matrix.** No infrastructure/service/
  deployment config for this CLI binary; least-privilege in the artifact
  re-verified at this HEAD: no setuid/setgid bits, runs as the invoking
  user, no privilege machinery in `src/`.

### Must-fix before cut-over (release-readiness findings, not gate ids)
1. **Flaky test suite**: `cargo test` is non-deterministic — builtins tests
   mutate the process-wide cwd while config::resolve tests derive temp dirs
   from `current_dir()` (intermittent failures in both feature configs); and
   `parse("#")` returns Ok with a zero-token segment, violating the
   parse-is-total property (runtime unaffected; loop ignores `#` lines
   pre-parse). Fix: serialise/decouple cwd-touching tests; align the parser
   or the property with the verified upstream contract. Details and repro in
   `demo/phase4-release-evidence.txt`.
2. **Audit emit-point coverage (residual of the Q27 fix)**: D15 wired the
   denial lines; the original's session-start `"Logged in"`, warning-counter
   `"lshell: user warned, counter: N"`, and noexec containment lines are
   still not emitted. Wire before any canary session (D10, phase 5) and
   extend the corpus with an audit-enabled case. Details in
   `demo/phase4-release-evidence-q27-recheck.txt`.
