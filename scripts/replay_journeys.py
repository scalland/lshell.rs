#!/usr/bin/env python3
"""P10 parity replay: the recorded journey corpus against the port.

Replays every case in ``corpus/cases/journeys/`` against the **ported**
interactive shell (the ``cutover``-feature build of ``lshell_rs``) using
the exact transcript convention of ``corpus/record_journeys.py``:
pexpect-driven PTY session, the literal prompt bytes ``<user>:~$``
re-appended after each prompt match, raw-byte transcripts, and the
child's exit status ("terminated" when the recorder/harness had to kill
the child).

The port runs behind the cutover flag (D-T6): this harness sets
``LSHELL_CUTOVER=1`` so ``flag::is_enabled()`` is true and
``shellcmd::run_main`` drives the session. The default build is *not*
replayed here — its journey-surface behaviour is the phase-1 stub.

Usage:
    cargo build --release --features cutover
    python3 scripts/replay_journeys.py [--binary PATH]

Exit code 0 when every case's transcript and exit status match the
recorded corpus; 1 otherwise (each mismatch is printed).
"""

import argparse
import getpass
import json
import os
import pexpect
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CASES_DIR = os.path.join(ROOT, "corpus", "cases", "journeys")
JOURNEY_CONFIG = os.path.join(CASES_DIR, "lshell-journeys.conf")
DEFAULT_BINARY = os.path.join(ROOT, "target", "release", "lshell_rs")
SPAWN_TIMEOUT = 10


def fail(msg):
    sys.stderr.write(f"error: {msg}\n")
    sys.exit(1)


def scrubbed_env(rec_home):
    """Environment for the child: pinned HOME/cwd, flag ON, no SSH noise.

    Mirrors record_journeys.scrubbed_env plus LSHELL_CUTOVER=1 (the D-T6
    flag must be set for the port to run the interactive session).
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


def replay_case(case, binary, prompt_re, prompt_bytes):
    """Drive one journey against the port; return (transcript, exit_text)."""
    rec_home = tempfile.mkdtemp(prefix="lshell-journeys-home-")
    try:
        argv = [binary, "--config", JOURNEY_CONFIG]
        argv += case.get("cli_args", [])
        child = pexpect.spawn(
            " ".join(shlex.quote(arg) for arg in argv),
            cwd=rec_home,
            env=scrubbed_env(rec_home),
            timeout=SPAWN_TIMEOUT,
            encoding=None,
        )
        transcript = b""
        try:
            child.expect(prompt_re)
            transcript += child.before or b""
            transcript += prompt_bytes
            for step in case.get("steps", []):
                if "raw" in step:
                    # Raw bytes (e.g. ^C for the Ctrl-C journey): sent
                    # verbatim, no appended newline.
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
                # journey-01 (no steps): terminate at the prompt, exactly
                # like the recorder did.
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


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--binary", default=DEFAULT_BINARY)
    args = ap.parse_args()

    if not os.access(args.binary, os.X_OK | os.R_OK):
        fail(f"port binary not usable at {args.binary}; build with "
             "'cargo build --release --features cutover' first")

    user = getpass.getuser()
    prompt_literal = f"{user}:~$"
    prompt_re = re.escape(prompt_literal)
    prompt_bytes = prompt_literal.encode()

    cases = sorted(
        f for f in os.listdir(CASES_DIR) if f.endswith(".session.json")
    )
    if not cases:
        fail(f"no journey cases under {CASES_DIR}")

    passed = 0
    mismatches = []
    for name in cases:
        with open(os.path.join(CASES_DIR, name), encoding="utf-8") as fh:
            case = json.load(fh)
        base = os.path.join(CASES_DIR, case["id"])
        with open(base + ".out", "rb") as fh:
            expected = fh.read()
        with open(base + ".exit", encoding="utf-8") as fh:
            expected_exit = fh.read().strip()

        transcript, exit_status = replay_case(case, args.binary, prompt_re, prompt_bytes)
        ok = transcript == expected and exit_status == expected_exit
        if ok:
            passed += 1
            print(f"PASS {case['id']}: {len(transcript)} bytes, exit {exit_status}")
        else:
            print(f"FAIL {case['id']}:")
            if transcript != expected:
                print(f"  transcript: expected {expected!r}")
                print(f"              got      {transcript!r}")
            if exit_status != expected_exit:
                print(f"  exit: expected {expected_exit!r}, got {exit_status!r}")
            mismatches.append(case["id"])

    print(f"\nreplayed {len(cases)} case(s): {passed} passed, "
          f"{len(mismatches)} mismatched")
    return 0 if not mismatches else 1


if __name__ == "__main__":
    sys.exit(main())