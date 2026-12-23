#!/usr/bin/env python3
"""R1b: Record the pexpect journey corpus against the pinned Python original.

This script drives the upstream lshell (pinned at tag 0.11.1, commit
eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf — see corpus/manifest.toml, D-T1)
through the product-manager journeys with pexpect and stores the EXACT
observed transcript of each journey as a data file under
``corpus/cases/journeys/``.

Journeys recorded
  01 login-prompt   : spawn, intro banner + prompt, clean teardown
  02 blocked-command: a command outside the allowed list is refused
  03 path-denial    : a command touching a forbidden path is refused
  04 limits         : warning counter exhausted -> session terminated, exit 1
  05 exit           : the exit command ends the session cleanly (exit 0)
  06 ctrl-c         : SIGINT at the prompt — upstream writes a newline and
                      re-prompts; the session survives (P10 rework round 3)

Per-case files written next to this script's corpus directory:
  <id>.session.json : the INPUTS (cli args + steps) — replay contract
  <id>.out          : the exact recorded transcript (raw PTY bytes, incl.
                      CR/LF and the prompt bytes; no normalization)
  <id>.exit         : the child's exit status after the session ended
                      ("0", "1", ... or "terminated" when the recorder had
                      to terminate the child, e.g. the login journey)

Discipline (same as scripts/run_upstream_tests.sh):
  * The pinned source is verified (D-T1): orig/lshell must exist as a git
    clone at the pinned commit. A mismatch fails loudly; nothing is recorded.
  * The recording environment is pinned (D-T5): this script must run on
    Python 3.12.3. It spawns the original with sys.executable so the
    recorded transcript comes from the pinned interpreter, never a stray
    `env python3`.
  * The oracle (R1a): the upstream pytest suite must be green before
    recording; that is a run-level precondition, asserted here only by
    name in the manifest. Run scripts/run_upstream_tests.sh first.

Every journey runs in a fresh temporary HOME used as both $HOME and the
process cwd, so the prompt (``<user>:~$ ``) and the path-ACL cwd check are
deterministic and independent of the caller's environment. SSH-related
environment variables are scrubbed to force local mode.

Usage:
  python3 corpus/record_journeys.py            # record (writes case files)
  python3 corpus/record_journeys.py --verify   # verify pins only, record nothing
"""

import argparse
import getpass
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

try:
    import pexpect
except ImportError:  # pragma: no cover - environment guard
    sys.stderr.write("error: pexpect is required to record journeys\n")
    sys.exit(1)

# --- pinned environment / source (D-T1, D-T5) ------------------------------
PY_VERSION = "3.12.3"
UPSTREAM_TAG = "0.11.1"
UPSTREAM_COMMIT = "eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf"

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
UPSTREAM_DIR = os.path.join(REPO_ROOT, "orig", "lshell")
LSHELL_BIN = os.path.join(UPSTREAM_DIR, "bin", "lshell")
CASES_DIR = os.path.join(SCRIPT_DIR, "cases", "journeys")
JOURNEY_CONFIG = os.path.join(CASES_DIR, "lshell-journeys.conf")

SPAWN_TIMEOUT = 10

# The journeys. `steps` is the replay contract; `expect` defaults to "prompt"
# (the recorder waits for the lshell prompt after each line) and is set to
# "eof" where the original terminates the session by itself.
JOURNEYS = [
    {
        "id": "journey-01-login-prompt",
        "description": (
            "Login: spawn the restricted shell, observe the intro banner and "
            "the first prompt. The recorder terminates the child after the "
            "prompt; no commands are sent."
        ),
        "cli_args": [],
        "steps": [],
        "teardown": "terminate",
    },
    {
        "id": "journey-02-blocked-command",
        "description": (
            "Blocked command: 'rm' is outside the allowed list, so the line "
            "is refused with a forbidden-command message and a remaining-"
            "violations warning. The session then exits cleanly."
        ),
        "cli_args": [],
        "steps": [
            {"send": "rm -rf /tmp/lshell-journey-blocked", "expect": "prompt"},
            {"send": "exit", "expect": "eof"},
        ],
        "teardown": "eof",
    },
    {
        "id": "journey-03-path-denial",
        "description": (
            "Path denial: 'ls ~root' targets /root, outside the allowed "
            "roots (home only by default), so the line is refused with a "
            "forbidden-path message. The session then exits cleanly."
        ),
        "cli_args": [],
        "steps": [
            {"send": "ls ~root", "expect": "prompt"},
            {"send": "exit", "expect": "eof"},
        ],
        "teardown": "eof",
    },
    {
        "id": "journey-04-limits",
        "description": (
            "Limits: with --warning_counter 1 the first violation warns "
            "('0 violations remaining'); the second violation terminates the "
            "session ('warning limit exceeded') with exit code 1."
        ),
        "cli_args": ["--warning_counter", "1"],
        "steps": [
            {"send": "rm journey-violation-one", "expect": "prompt"},
            {"send": "rm journey-violation-two", "expect": "eof"},
        ],
        "teardown": "eof",
    },
    {
        "id": "journey-05-exit",
        "description": (
            "Exit: 'exit' ends the restricted shell session cleanly; the "
            "child reaches EOF with exit code 0."
        ),
        "cli_args": [],
        "steps": [
            {"send": "exit", "expect": "eof"},
        ],
        "teardown": "eof",
    },
    {
        "id": "journey-06-ctrl-c",
        "description": (
            "Ctrl-C: at the prompt, SIGINT interrupts the pending input; "
            "the shell survives — upstream cmdloop catches KeyboardInterrupt, "
            "writes a newline and re-prompts (the same prompt bytes). A "
            "subsequent allowed command then runs normally and 'exit' ends "
            "the session cleanly."
        ),
        "cli_args": [],
        "steps": [
            # Raw byte: ^C (0x03) with no newline — the terminal driver
            # raises SIGINT on the pending input() read.
            {"raw": "\x03", "expect": "prompt"},
            {"send": "echo ctrl-c-alive", "expect": "prompt"},
            {"send": "exit", "expect": "eof"},
        ],
        "teardown": "eof",
    },
]


def fail(msg):
    sys.stderr.write(f"error: {msg}\n")
    sys.exit(1)


def verify_environment():
    """Assert the pinned interpreter and pinned upstream source (D-T1/D-T5)."""
    actual = "%d.%d.%d" % sys.version_info[:3]
    if actual != PY_VERSION:
        fail(
            f"D-T5 pins the recording environment to Python {PY_VERSION}; "
            f"running under {actual} ({sys.executable}). Refusing to record."
        )

    if not os.path.isdir(os.path.join(UPSTREAM_DIR, ".git")):
        fail(
            f"pinned upstream clone not found at {UPSTREAM_DIR}; run "
            "scripts/run_upstream_tests.sh or scripts/pin_upstream.sh first"
        )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=UPSTREAM_DIR,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if head != UPSTREAM_COMMIT:
        fail(
            f"orig/lshell is at {head}, expected pinned {UPSTREAM_TAG} "
            f"({UPSTREAM_COMMIT}); refusing to record against a mismatched source"
        )
    if not os.access(LSHELL_BIN, os.X_OK | os.R_OK):
        fail(f"lshell entry point not usable at {LSHELL_BIN}")


def scrubbed_env(rec_home):
    """Environment for the child: pinned HOME/cwd, no SSH contamination."""
    env = os.environ.copy()
    env["HOME"] = rec_home
    env["PWD"] = rec_home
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


def record_journey(journey, prompt_re, prompt_bytes):
    """Drive one journey and return (transcript_bytes, exit_status_text)."""
    rec_home = tempfile.mkdtemp(prefix="lshell-journeys-home-")
    try:
        argv = [sys.executable, LSHELL_BIN, "--config", JOURNEY_CONFIG]
        argv += journey["cli_args"]
        # pexpect.spawn takes a command string; quote each argument so the
        # pinned interpreter, entry point and config paths survive verbatim.
        child = pexpect.spawn(
            " ".join(shlex.quote(arg) for arg in argv),
            cwd=rec_home,
            env=scrubbed_env(rec_home),
            timeout=SPAWN_TIMEOUT,
            encoding=None,  # raw bytes: the transcript is stored verbatim
        )
        transcript = b""
        try:
            child.expect(prompt_re)
            # The prompt bytes are part of the observable output; child.before
            # stops *before* the match, so re-append the literal prompt when
            # the step waited for the prompt (never on EOF: there child.match
            # is the EOF sentinel, not a re.Match).
            transcript += child.before or b""
            transcript += prompt_bytes
            for step in journey["steps"]:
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
            if journey.get("teardown") == "terminate" and child.isalive():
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


def write_case(journey, transcript, exit_status):
    os.makedirs(CASES_DIR, exist_ok=True)
    base = os.path.join(CASES_DIR, journey["id"])

    session = {
        "id": journey["id"],
        "description": journey["description"],
        "config": "lshell-journeys.conf",
        "cli_args": journey["cli_args"],
        "steps": journey["steps"],
        "spawn": {
            "argv": [
                "<python 3.12.3>",
                "orig/lshell/bin/lshell",
                "--config",
                "<corpus/cases/journeys/lshell-journeys.conf>",
            ]
            + journey["cli_args"],
            "cwd": "<fresh temp dir; also exported as HOME>",
            "env_notes": "SSH_*/SSH_ORIGINAL_COMMAND/LSHELL_ARGS/LSHELL_SESSION_ID/LPS1 removed",
        },
        "timeout": SPAWN_TIMEOUT,
        "expect_after_spawn": "<user>:~\\$  (prompt; regex, not literal)",
        "transcript": f"{journey['id']}.out",
        "exit_status": f"{journey['id']}.exit",
    }
    with open(base + ".session.json", "w", encoding="utf-8") as fh:
        json.dump(session, fh, indent=2)
        fh.write("\n")
    with open(base + ".out", "wb") as fh:
        fh.write(transcript)
    with open(base + ".exit", "w", encoding="utf-8") as fh:
        fh.write(exit_status + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--verify",
        action="store_true",
        help="verify the pinned source/environment only; record nothing",
    )
    args = ap.parse_args()

    verify_environment()
    if args.verify:
        print(
            f"pins OK: python {PY_VERSION}, orig/lshell at {UPSTREAM_TAG} "
            f"({UPSTREAM_COMMIT})"
        )
        return 0

    user = getpass.getuser()
    # Same prompt convention as the upstream functional tests: "<user>:~$".
    prompt_literal = f"{user}:~$"
    prompt_re = re.escape(prompt_literal)
    prompt_bytes = prompt_literal.encode()

    if not os.path.isfile(JOURNEY_CONFIG):
        fail(f"journey config missing at {JOURNEY_CONFIG}")

    failures = 0
    for journey in JOURNEYS:
        try:
            transcript, exit_status = record_journey(journey, prompt_re, prompt_bytes)
        except (pexpect.TIMEOUT, pexpect.EOF, Exception) as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL {journey['id']}: {exc.__class__.__name__}: {exc}")
            continue
        write_case(journey, transcript, exit_status)
        print(
            f"OK   {journey['id']}: {len(transcript)} bytes recorded, "
            f"exit status {exit_status}"
        )

    if failures:
        fail(f"{failures} journey(s) failed to record; nothing to trust")
    print(f"recorded {len(JOURNEYS)} journeys into {CASES_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())