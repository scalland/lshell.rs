#!/usr/bin/env bash
#
# Parity replay harness — the ONE owner of the parity harness (gate Q3 runs
# this exact path; card D5).
#
# What it does
#   For every recorded case under corpus/cases/ (a `<id>.session.json` plus
#   the recorded `<id>.out` transcript and `<id>.exit` status, recorded by
#   corpus/record_journeys.py against the pinned Python original), it replays
#   the same input/session against the built `lshell.rs` over a PTY and diffs
#   the observable output byte-for-byte against the recorded expectation.
#   Exit code is non-zero on any mismatch (or any case that could not be
#   executed); a per-case executed-vs-total table is printed.
#
# PRECONDITION (documented here and ENFORCED by this script)
#   The port must be replayed as a **flag-on** build (D-T6):
#
#     cargo build --release --features cutover
#     export LSHELL_CUTOVER=1        # the env export the flag module (D3)
#                                    # defines; run_corpus.sh sets it itself
#
#   The script rebuilds the flag-on binary itself on every run, so a stale
#   or default artifact can never be replayed by accident. Against a
#   default (flag-off) build the binary prints the phase-1 stub banner
#   instead of running the shell; a stub-guard probe below aborts the run
#   if the binary still answers with that stub while LSHELL_CUTOVER is set.
#   Stub output can therefore never be counted as a parity pass — a flag-off
#   run either aborts in the guard or fails the byte-diff on every case.
#
#   The replay environment mirrors corpus/record_journeys.py exactly:
#   fresh temp dir as both $HOME and cwd (the prompt pins "<user>:~$"),
#   SSH_*/LSHELL_ARGS/LSHELL_SESSION_ID/LPS1 scrubbed, raw-PTY transcript
#   bytes (CR/LF included, no normalization), and the child's exit status
#   ("terminated" when the harness had to kill the child) compared too.
#
# Metadata
#   Pinned commit, recording environment, license position and the
#   hardeninit/systemsetup corpus exclusions live in ONE place:
#   corpus/manifest.toml. tests/parity/corpus_manifest.json is a thin
#   pointer to it and adds only harness-level fields (D5 round-3 review:
#   no second copy of the metadata, so it cannot drift).
#
#   The parity claim covers EXECUTED cases only (port-track note); the
#   printed table shows executed-vs-total so unexecuted cases are visible.
#
# Requirements: cargo, a pinned Python with `pexpect` (the recording
# interpreter, Python 3.12.3 per corpus/manifest.toml).
#
# Usage:  bash tests/parity/run_corpus.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

BIN="$ROOT/target/release/lshell_rs"

echo "== D5 parity harness: building the flag-on binary (precondition) =="
# The cutover cargo feature is the compile-time half of the D-T6 gate;
# without it the binary can never run the ported shell, so it is not
# optional even if a flag-on artifact already exists.
cargo build --release --features cutover

# The env half of the D-T6 gate (env export defined by the flag module, D3).
# Every replayed child also receives it explicitly (see the Python section).
export LSHELL_CUTOVER=1

echo "== D5 parity harness: stub guard (flag-off builds must not replay) =="
# Probe: with LSHELL_CUTOVER set, a flag-on build runs shellcmd::run_main
# (which fails on the missing default config or errors), while a flag-off
# build always prints the phase-1 stub banner "lshell.rs <version>" and
# exits 0. If the probe answers with the stub, refuse to continue: stub
# output is never parity evidence.
probe_out="$(LSHELL_CUTOVER=1 timeout 10 "$BIN" </dev/null 2>&1 || true)"
if printf '%s\n' "$probe_out" | grep -Eq '^lshell\.rs [0-9]'; then
    echo "error: $BIN still answers with the flag-off stub banner while" \
         "LSHELL_CUTOVER=1 is set; refusing to replay a stub as parity." >&2
    exit 2
fi

echo "== D5 parity harness: replaying corpus/cases/ against the flag-on build =="
python3 - <<'PY'
"""Replay every recorded case under corpus/cases/ against the port.

Mirrors corpus/record_journeys.py's transcript convention byte-for-byte:
pexpect PTY session, literal prompt "<user>:~$" re-appended after each
prompt match, raw-byte transcripts, child exit status compared alongside
the transcript. Exits 0 only when every case executed AND matched.
"""

import getpass
import json
import os
import re
import shlex
import shutil
import sys
import tempfile

try:
    import pexpect
except ImportError:  # pragma: no cover - environment guard
    sys.stderr.write("error: pexpect is required to replay the corpus\n")
    sys.exit(2)

ROOT = os.getcwd()
BIN = os.path.join(ROOT, "target", "release", "lshell_rs")
CASES_DIR = os.path.join(ROOT, "corpus", "cases")

if not os.access(BIN, os.X_OK | os.R_OK):
    sys.stderr.write(f"error: flag-on binary not usable at {BIN}\n")
    sys.exit(2)

# Every recorded case: recursive over corpus/cases/ so future corpora
# (R2+) are picked up without touching this harness.
case_paths = []
for dirpath, _dirnames, filenames in os.walk(CASES_DIR):
    for name in sorted(filenames):
        if name.endswith(".session.json"):
            case_paths.append(os.path.join(dirpath, name))
case_paths.sort()

if not case_paths:
    sys.stderr.write(f"error: no recorded cases under {CASES_DIR}\n")
    sys.exit(2)

user = getpass.getuser()
prompt_literal = f"{user}:~$"
prompt_re = re.escape(prompt_literal)
prompt_bytes = prompt_literal.encode()


def scrubbed_env(rec_home):
    """Child env: pinned HOME/cwd, cutover flag ON, no SSH contamination.

    Same list as the recorder's scrubbed_env plus LSHELL_CUTOVER=1 (D-T6:
    the replayed port only runs the interactive shell with the flag on).
    """
    env = os.environ.copy()
    env["HOME"] = rec_home
    env["PWD"] = rec_home
    env["LSHELL_CUTOVER"] = "1"
    for var in (
        "SSH_CLIENT",
        "SSH_TTY",
        "SSH_CONNECTION",
        "SSH_ORIGINAL_COMMAND",
        "LSHELL_ARGS",
        "LSHELL_SESSION_ID",
        "LPS1",
    ):
        env.pop(var, None)
    return env


def replay_case(case, case_dir):
    """Drive one case against the port; return (transcript, exit_text)."""
    rec_home = tempfile.mkdtemp(prefix="lshell-parity-home-")
    try:
        argv = [BIN, "--config", os.path.join(case_dir, case["config"])]
        argv += case.get("cli_args", [])
        child = pexpect.spawn(
            " ".join(shlex.quote(arg) for arg in argv),
            cwd=rec_home,
            env=scrubbed_env(rec_home),
            timeout=case.get("timeout", 10),
            encoding=None,  # raw bytes: diffed against the raw recording
        )
        transcript = b""
        try:
            child.expect(prompt_re)
            transcript += child.before or b""
            transcript += prompt_bytes
            for step in case.get("steps", []):
                if "raw" in step:
                    # Raw bytes (e.g. ^C): sent verbatim, no newline.
                    child.send(step["raw"].encode("latin-1"))
                else:
                    child.sendline(step["send"].encode())
                if step.get("expect", "prompt") == "eof":
                    child.expect(pexpect.EOF)
                    transcript += child.before or b""
                else:
                    child.expect(prompt_re)
                    transcript += (child.before or b"") + prompt_bytes
        finally:
            if not case.get("steps") and child.isalive():
                # No steps (login-only case): terminate at the prompt,
                # exactly like the recorder did.
                child.terminate(force=True)
                exit_status = "terminated"
            elif child.isalive():
                child.close()
                exit_status = "terminated"
            else:
                child.close()
                code = child.exitstatus
                exit_status = "terminated" if code is None else str(code)
        return transcript, exit_status
    finally:
        shutil.rmtree(rec_home, ignore_errors=True)


results = []  # (id, executed, match, note)
for path in case_paths:
    with open(path, encoding="utf-8") as fh:
        case = json.load(fh)
    case_dir = os.path.dirname(path)
    base = os.path.join(case_dir, case["id"])
    with open(base + ".out", "rb") as fh:
        expected = fh.read()
    with open(base + ".exit", encoding="utf-8") as fh:
        expected_exit = fh.read().strip()

    try:
        transcript, exit_status = replay_case(case, case_dir)
    except Exception as exc:  # noqa: BLE001 - a replay error is a not-executed case
        results.append((case["id"], "no", "no", f"{exc.__class__.__name__}: {exc}"))
        continue

    transcript_ok = transcript == expected
    exit_ok = exit_status == expected_exit
    note = ""
    if not transcript_ok:
        note += f"transcript differs (expected {len(expected)}B, got {len(transcript)}B)"
    if not exit_ok:
        note += ("; " if note else "") + f"exit: want {expected_exit!r}, got {exit_status!r}"
    results.append(
        (case["id"], "yes", "yes" if (transcript_ok and exit_ok) else "no", note)
    )

width = max(30, max(len(r[0]) for r in results) + 2)
print(f"{'CASE'.ljust(width)}{'EXECUTED':^11}{'MATCH':^9}NOTES")
print("-" * (width + 24))
for cid, executed, matched, note in results:
    print(f"{cid.ljust(width)}{executed:^11}{matched:^9}{note}")

executed = sum(1 for r in results if r[1] == "yes")
matched = sum(1 for r in results if r[2] == "yes")
total = len(results)
print("-" * (width + 24))
print(f"total: {executed}/{total} executed, {matched}/{total} match")
print("parity claim covers executed cases only (port-track note)")

sys.exit(0 if executed == total and matched == total else 1)
PY