# Release runbook — `lshell.rs` two-slot swap and cut-over checklist

Run: `20261223-141009-port-https-github-com-ghantoos` · Integration branch:
`tech-team/20261223-141009-port-https-github-com-ghantoos` · Card W2.

Port source: upstream lshell **0.11.1**, tag `0.11.1`, commit
`eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf` (pinned; recorded in
`corpus/manifest.toml`, pinned by `scripts/pin_upstream.sh`).
License: **GPL-3.0-or-later** (derivative of GPL upstream; declared in
`LICENSE` and `Cargo.toml`, D-T2).

**Ground rule: no real login shell switches to `lshell.rs` before the CEO's
cut-over decision (`cutover switch|hold`).** Until that decision the
deliverable ships flag-off and is not installed as a login shell.

---

## 1. Current state — flag-off default (asserted)

- The port ships behind a two-half gate (D-T6, `src/flag.rs`):
  1. compile-time cargo feature `cutover` (declared in `Cargo.toml`), **off
     by default**, and
  2. environment variable `LSHELL_CUTOVER` present and non-empty.
- The flag is ON only when **both** hold. A default build (no feature) can
  **never** be enabled by the environment — the interactive session code is
  compiled out entirely (`src/shellcmd.rs`, `src/main.rs`).
- A default build/run exhibits flag-off behaviour: prints the version banner
  `lshell.rs 0.11.1` and exits 0.
- **Kill switch**: keep the flag off — unset `LSHELL_CUTOVER` (or rebuild
  without `--features cutover`) and the default behaviour returns. The
  heavier kill switch is the two-slot swap-back below. A flag-removal card
  is scheduled post-cut-over.

## 2. Build the artifacts

From the repository root, with the pinned toolchain (`rust-toolchain.toml`):

```sh
# Default (flag-off) build — what ships today; banner-only behaviour.
cargo build --release --locked

# Cutover build — the artifact that can serve real sessions (needs the
# LSHELL_CUTOVER env var at runtime as well).
cargo build --release --locked --features cutover

# The user-facing artifact: cargo emits target/release/lshell_rs; the build
# step renames it to target/release/lshell.rs (see Cargo.toml notes).
mv target/release/lshell_rs target/release/lshell.rs
```

Before any install, verify the artifact:

```sh
ls -l target/release/lshell.rs        # mode 0755 after install; no setuid/setgid bits
./target/release/lshell.rs            # flag-off: prints "lshell.rs 0.11.1", exit 0
```

## 3. Two-slot (blue/green) entry-point swap

There is no service mesh: the delivery unit is the `lshell` command itself,
the entry point referenced by `/etc/passwd` (login shell) or an ssh
forced-command. Two slots, never both active:

- **Slot A (blue, current)** — the Python original `lshell` (tag 0.11.1).
  Stays the login shell for **every** user until CEO cut-over. Never touched
  before then.
- **Slot B (green, new)** — `target/release/lshell.rs` from the cutover build
  above, installed to `/usr/local/bin/lshell.rs` (root-owned, mode 0755, no
  setuid; the shell itself always runs as the invoking user — least
  privilege).

### 3.1 Canary first (only after the CEO approves `cutover switch`)

1. Copy the cutover artifact into place:
   `install -m 0755 -o root target/release/lshell.rs /usr/local/bin/lshell.rs`.
2. Point **exactly one** canary account at it (login shell or ssh
   forced-command) with `LSHELL_CUTOVER=1` in that session's environment.
3. Observe the canary session against the recorded original:
   - parity of prompts, warnings, warning counter, exit behaviour;
   - audit log lines byte-diffed against the pinned original
     (`security_audit_json`, `logpath`/`logfilename` semantics);
   - no panics/crashes; startup latency within budget (hyperfine < 100 ms);
   - **no allow/deny verdict mismatch — any mismatch is an immediate
     rollback (security failure), not a UX bug.**
4. An empty audit log during a canary denial is a stop condition, not a pass.

### 3.2 The swap (blue → green)

```sh
# 1. Rename the original entry point out of the way (never delete it).
mv /usr/local/bin/lshell /usr/local/bin/lshell.orig

# 2. Symlink the new binary into the vacated slot.
ln -s /usr/local/bin/lshell.rs /usr/local/bin/lshell

# 3. Verify the switch.
ls -l /usr/local/bin/lshell /usr/local/bin/lshell.orig /usr/local/bin/lshell.rs
```

Do **not** switch root/admin or production service accounts before the
canary passes.

### 3.3 Rollback (green → blue) — a single rename

```sh
rm /usr/local/bin/lshell                       # the symlink
mv /usr/local/bin/lshell.orig /usr/local/bin/lshell
```

The original binary is never deleted, so rollback is instantaneous and
lossless (no data migration exists). Rollback triggers: any audit-format
divergence, any panic/crash, any allow/deny verdict mismatch, or startup
latency p95 > 100 ms / worse than the recorded Python original.

## 4. CEO cut-over checklist — `cutover switch|hold`

The CEO signs one of two decisions. Before signing, this runbook asserts:

| # | Item | What to check | Evidence |
|---|------|---------------|----------|
| 1 | **Flag state** | Default build is flag-OFF: banner-only, exit 0; cutover behaviour requires feature `cutover` **and** `LSHELL_CUTOVER`; a default build can never be enabled. Kill switch = keep the flag / swap slots back. | `src/flag.rs` (`is_enabled`, `status`); default-build run in §2 |
| 2 | **Parity report** | Corpus replay harness green (`tests/parity/run_corpus.sh` against `corpus/`); claim covers **executed cases only**; explicit gap: `hardeninit`/`systemsetup` host-setup modules excluded (CTO ruling). | `corpus/manifest.toml`, parity reports under `corpus/` |
| 3 | **License position** | Deliverable is **GPL-3.0-or-later**, matching upstream's `pyproject.toml` declaration (authoritative over GitHub's detector); stated in `LICENSE` and `Cargo.toml` (D-T2). | `LICENSE`, `Cargo.toml`, `corpus/manifest.toml` `[license]` |
| 4 | **Robustness** | Hostile-input suite green: zero panics, clean error exits. | `tests/robustness.rs` |
| 5 | **Performance** | Startup benchmark vs the Python original on the pinned host: < 100 ms, no worse than the original. | hyperfine record (phase-5 delivery docs) |
| 6 | **Known gaps** | Residual phase-4 items (audit emit-point coverage beyond denial lines; test-suite determinism fixes) resolved or explicitly accepted. | phase-4 release evidence (below) |

Then the CEO decides:

- **`cutover switch`** → execute §3.1 canary, then §3.2 swap; schedule the
  flag-removal card (remove the `cutover` feature + `LSHELL_CUTOVER` check,
  making the Rust binary the unconditional behaviour).
- **`cutover hold`** → nothing changes: Slot A (the Python original) stays
  the login shell everywhere; the flag stays off; the artifact remains
  available for a later decision. A re-sync to upstream master/engine-v2
  (with its security hardening) is a follow-on decision that would require
  re-recording the parity corpus (D-T1).

## 5. Phase release history (appendix)

Per-phase release-readiness gate verifications (Q25/Q26/Q27/Q15) were
recorded during phases 1–4 and are preserved in the evidence files; the
runbook above supersedes the earlier per-phase deploy notes:

- Phase 1 — skeleton crate + pinned upstream; `cutover` feature declared
  off by default (no separate evidence file; this runbook's §1 asserts the
  flag state).
- Phase 2 — `demo/phase2-release-evidence.txt` (parser + audit ports;
  formatter byte-parity).
- Phase 3 — `demo/phase3-release-evidence.txt` (config/authorizer/executor/
  builtins/flag; journey + edge-case corpora; parity harness green).
- Phase 4 — `demo/phase4-release-evidence.txt` and
  `demo/phase4-release-evidence-q27-recheck.txt` (interactive shell behind
  the flag; robustness suite; audit emission wired with byte-parity;
  pre-cut-over must-fix list referenced in checklist item 6).

Full history: `git log -- demo/release-plan.md` on the integration branch.