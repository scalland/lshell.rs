# lshell.rs

A pure-Rust port of [lshell](https://github.com/ghantoos/lshell) 0.11.1 —
the Python-based restricted shell (lshell) that limits what commands a
user may run. This port aims for **behaviour parity** with the pinned
upstream release (tag `0.11.1`, commit `eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf`,
see `corpus/manifest.toml`), verified by replaying recorded behaviour
corpora against both implementations.

> **Status: behind a cut-over flag.** The ported shell is off by default;
> default builds print a version banner and exit. See
> [Flag state](#flag-state) below. A real login shell switches to this
> binary only after an explicit cut-over decision by the project owner.

## What this is (and is not)

- **Is** a behaviour-parity port of lshell 0.11.1: config parsing, command
  parsing, authorisation, execution, builtins, audit logging, and the
  interactive shell loop, reproduced to match the recorded original
  behaviour byte-for-byte where observable.
- **Is not** a rewrite-with-changes: where the original and a "nicer"
  behaviour diverge, the original wins (parity beats prettiness).
- **Does not** include the root-only host-setup modules (`hardeninit`,
  `systemsetup`): they are out of the binary's runtime scope; see
  [Parity claim scope](#parity-claim-scope).

## Build

Requires a Rust toolchain (pinned by `rust-toolchain.toml`) and Cargo.

```sh
cargo build --release
```

Cargo emits the binary as `target/release/lshell_rs` (dots are invalid in
Cargo package/binary names); the documented build step renames it to the
user-facing artifact:

```sh
mv target/release/lshell_rs target/release/lshell.rs
./target/release/lshell.rs --config <lshell.conf>   # the restricted shell
```

On Ubuntu/Debian, the release pipeline also publishes per-arch `.deb`
packages (`lshell-rs_<version>_<arch>.deb`, amd64 + arm64):

```sh
sudo apt install ./lshell-rs_<version>_<arch>.deb   # or: dpkg -i ...
lshell.rs --config <lshell.conf>
```

## Run

```sh
# default build: the ported restricted shell (needs a config file)
./target/release/lshell.rs --config <lshell.conf>

# without --config the shell searches /etc/lshell/lshell.conf, then
# /etc/lshell.rs/lshell.conf (port default chain; upstream's single
# /etc/lshell.conf is deliberately not consulted)
./target/release/lshell.rs
```

The interactive shell reads a config file in the upstream lshell format
(`[global]`, `[default]`, `[grp:<name>]`, `[<username>]` sections with
`key : value` lines — `allowed`, `forbidden`, `strict`, `logpath`,
`loglevel`, limits, etc.). For the full config reference, see the
original's documentation (`orig/lshell/` after `scripts/pin_upstream.sh`,
or the upstream README/manpage); this port emulates the same `configparser`
semantics, so existing lshell configs work unchanged.

## Flag state (cut over 2026-12-24)

The port originally shipped behind a two-part cut-over flag (compile-time
`cutover` feature, default off, plus the `LSHELL_CUTOVER` env variable).
At the CEO's cut-over decision (board `cutover switch`, 2026-12-24) the
`cutover` feature became a **default** feature and the env requirement was
dropped: a plain `cargo build --release` **is** the working restricted
shell.

The kill switch is the build itself: `cargo build --release
--no-default-features` restores the phase-1 stub behaviour (version
banner, exit 0). A dedicated flag-removal card is scheduled
post-stabilisation; the two-slot blue/green swap runbook lives in
`demo/release-plan.md`.

## Parity claim scope

The port is verified by **parity-by-replay**: behaviour corpora recorded
against the pinned Python original (pexpect PTY transcripts, config
parse cases, executor/builtins parity cases) are replayed against the
port and diffed byte-for-byte.

- The parity claim covers **executed cases only** — a match covers the
  cases you run, not every possible behaviour.
- **Exclusions** (stated explicitly): the root-only host-setup modules
  `hardeninit` and `systemsetup` are excluded from the runtime scope and
  the parity claim. Known journey gaps (SSH remote mode, overssh/scp/sftp,
  timer expiry, aliases, completion, script mode, env_vars, containment
  session limits) are tracked in `corpus/manifest.toml` and the delivery
  report.
- The upstream oracle pytest suite for tag 0.11.1 contains 403 tests;
  400 run green, and 3 completion tests hardwired to a runner's live
  home directory are deselected as a documented parity gap
  (escalation E1, resolved by the PM).

## License

GPL-3.0-or-later, as a derivative work of the GPL-licensed upstream
(authoritative source: upstream `pyproject.toml`). See `LICENSE`.

## Upstream pin

The port is built against the frozen tag, not master. `scripts/pin_upstream.sh`
clones/verifies `orig/lshell` at tag `0.11.1`
(commit `eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf`). Master HEAD at pin
time (`05fad5b`) is recorded as a divergence reference only.