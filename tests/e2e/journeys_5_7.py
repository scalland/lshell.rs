#!/usr/bin/env python3
"""T9 — E2E pty journeys 5-7 (gate Q5, part 2).

Three product-manager journeys, driven through real PTYs with pexpect:

* journey 5 — aliases/limits, against the **flag-ON** build
  (``cargo build --features cutover`` + ``LSHELL_CUTOVER``): alias
  expansion (``aliases`` config), the violation-count limit
  (``warning_counter`` counting down to ``session terminated``), the
  ``timer`` time limit (``Time is up.``), and strict mode (a command
  outside ``allowed`` is a counted "forbidden command" violation).
* journey 6 — hostile input session, flag-ON build: oversized lines,
  shell-metacharacter soup and unicode must never panic the shell;
  the session exits cleanly.
* journey 7 — cut-over contract (2026-12-24, board ``cutover switch``;
  rewritten from the original flag-gated-delivery G4 assertion): the
  **default** build (``cutover`` is a default feature) IS the working
  restricted shell; the stub (version banner, exit 0) only exists with
  ``--no-default-features``; the ``LSHELL_CUTOVER`` env no longer gates
  anything — it can neither enable the stub nor disable the shell.

Runnable standalone (``python3 tests/e2e/journeys_5_7.py``; exit 0 iff
every journey passes) and by the T8 runner
(``tests/e2e/run_journeys.sh``) which globs and runs each ``*.py``.
Deterministic: builds are cached under ``target/e2e-t9/`` and every
spawn runs in a fresh temp HOME.

Expected red state at authoring time: journey 5's alias assertions
fail because the interactive shell does not expand configured aliases
yet (feature missing); journeys 6-7 encode the flag wiring that P10/D3
landed and pass.
"""

import getpass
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
    sys.stderr.write("error: pexpect is required (pip install pexpect)\n")
    sys.exit(1)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SPAWN_TIMEOUT = 10
BUILD_TIMEOUT = 600
SCRUB_VARS = (
    "SSH_CLIENT",
    "SSH_TTY",
    "SSH_CONNECTION",
    "SSH_ORIGINAL_COMMAND",
    "LSHELL_ARGS",
    "LSHELL_SESSION_ID",
    "LPS1",
)

FAILURES = []


def report(journey, ok, detail=""):
    status = "PASS" if ok else "FAIL"
    print(f"{status} {journey}{(': ' + detail) if detail else ''}")
    if not ok:
        FAILURES.append(journey)
    return ok


# ----------------------------------------------------------------------
# Builds: one default (no feature) and one cutover-feature artifact,
# each in its own target dir so neither clobbers target/release.
# ----------------------------------------------------------------------

def build(tag, features=None, no_default=False):
    """Build the port into target/e2e-t9/<tag>; return the binary path."""
    target_dir = os.path.join(ROOT, "target", "e2e-t9", tag)
    cmd = ["cargo", "build", "--release", "--target-dir", target_dir]
    if features:
        cmd += ["--features", features]
    if no_default:
        cmd += ["--no-default-features"]
    proc = subprocess.run(
        cmd, cwd=ROOT, capture_output=True, text=True, timeout=BUILD_TIMEOUT
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"cargo build ({tag}) failed rc={proc.returncode}:\n{proc.stderr}"
        )
    binary = os.path.join(target_dir, "release", "lshell_rs")
    if not os.access(binary, os.X_OK):
        raise RuntimeError(f"built binary not usable at {binary}")
    return binary


def scrubbed_env(home, cutover=False):
    """Child env: pinned HOME/cwd, scrubbed SSH/LSHELL noise.

    ``cutover=True`` exports LSHELL_CUTOVER=1 (the env half of the D-T6
    gate); the compile-time half is decided by which binary is used.
    """
    env = os.environ.copy()
    env["HOME"] = home
    env["PWD"] = home
    for var in SCRUB_VARS:
        env.pop(var, None)
    if cutover:
        env["LSHELL_CUTOVER"] = "1"
    else:
        env.pop("LSHELL_CUTOVER", None)
    return env


# ----------------------------------------------------------------------
# Shared pty plumbing (same conventions as scripts/replay_journeys.py).
# ----------------------------------------------------------------------

def spawn(binary, config_path, home, cutover=True):
    argv = [binary, "--config", config_path]
    return pexpect.spawn(
        " ".join(shlex.quote(arg) for arg in argv),
        cwd=home,
        env=scrubbed_env(home, cutover=cutover),
        timeout=SPAWN_TIMEOUT,
        encoding=None,
    )


def prompt_re():
    user = getpass.getuser()
    return re.escape(f"{user}:~$")


def write_config(directory, body):
    path = os.path.join(directory, "lshell-t9.conf")
    header = (
        "# T9 journey config — mirrors corpus/cases/journeys conventions:\n"
        "# logpath required upstream even at loglevel 0; loglevel 0 keeps\n"
        "# CRITICAL messages on stderr and opens no log files.\n"
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(header + body)
    return path


BASE_GLOBAL = "[global]\nlogpath : {logpath}\nloglevel : 0\n\n[default]\n"


# ----------------------------------------------------------------------
# Journey 5 — aliases/limits (flag-ON build).
# ----------------------------------------------------------------------

def journey_5(binary):
    home = tempfile.mkdtemp(prefix="lshell-t9-j5-")
    try:
        # Marker file so the alias->`ls -l` expansion is observable.
        with open(os.path.join(home, "T9-MARKER"), "w", encoding="utf-8") as fh:
            fh.write("alias proof\n")

        conf = write_config(
            home,
            BASE_GLOBAL.format(logpath=os.path.join(home, "logs"))
            + "allowed : ['ls', 'echo']\n"
            + "forbidden : []\n"
            + "strict : 1\n"
            + "warning_counter : 2\n"
            + "aliases : {'ll': 'ls -l'}\n"
            + "timer : 0\n",
        )
        pre = prompt_re()
        child = spawn(binary, conf, home, cutover=True)
        transcript = b""
        detail = ""
        try:
            child.expect(pre)
            transcript += child.before or b""

            # 5a. alias expansion: 'll' -> 'ls -l' must run and list the
            # marker file (strict mode authorizes the *expanded* line).
            child.sendline(b"ll")
            child.expect(pre)
            transcript += child.before or b""
            if b"forbidden command" in transcript:
                detail = (
                    "'ll' was denied as a forbidden command instead of "
                    "expanding via aliases"
                )
            elif b"T9-MARKER" not in transcript:
                detail = "alias 'll' did not expand to 'ls -l' (marker not listed)"

            # 5b. violation-count limit. Upstream sec.py::warn_count
            # decrements FIRST and terminates only when the counter goes
            # below zero, so with warning_counter : 2 the session survives
            # two violations ("1 violation remaining", then "0 violations
            # remaining") and terminates on the THIRD (exit 1) — the
            # recorded corpus journey-04 (counter=1, terminate on the 2nd)
            # pins exactly this semantics.
            if not detail:
                child.sendline(b"rm t9-violation-one")
                child.expect(pre)
                transcript += child.before or b""
                if b'lshell: forbidden command: "rm"' not in transcript:
                    detail = "strict mode did not count 'rm' as forbidden"
                elif b"1 violation remaining before session termination" not in transcript:
                    detail = "warning_counter did not count down (expected '1 violation remaining'; singular at exactly 1, per upstream sec.py violation_label and the recorded corpus)"
                else:
                    child.sendline(b"rm t9-violation-two")
                    child.expect(pre)
                    transcript += child.before or b""
                    if b"0 violations remaining before session termination" not in transcript:
                        detail = "second violation did not warn '0 violations remaining' (upstream decrements first, terminates below zero)"
                    else:
                        child.sendline(b"rm t9-violation-three")
                        child.expect(pexpect.EOF)
                        transcript += child.before or b""
                        if b"session terminated: warning limit exceeded" not in transcript:
                            detail = "session did not terminate at the warning limit"
                        else:
                            child.close()
                            if child.exitstatus != 1:
                                detail = f"termination exit status {child.exitstatus}, expected 1"
        except pexpect.TIMEOUT:
            detail = detail or f"timeout in journey 5a/5b: {detail}"
        finally:
            if child.isalive():
                child.terminate(force=True)
                child.close(False)
        report("journey-05-aliases-limits", not detail, detail)

        # 5c. time limit: timer : 2 ends the session with 'Time is up.'.
        home2 = tempfile.mkdtemp(prefix="lshell-t9-j5t-")
        try:
            conf2 = write_config(
                home2,
                BASE_GLOBAL.format(logpath=os.path.join(home2, "logs"))
                + "allowed : ['echo']\n"
                + "forbidden : []\n"
                + "strict : 1\n"
                + "warning_counter : 2\n"
                + "timer : 2\n",
            )
            child = spawn(binary, conf2, home2, cutover=True)
            detail2 = ""
            try:
                child.expect(pre)
                child.sendline(b"echo alive")
                # The timer fires on the wall clock; 'Time is up.' must
                # surface and the process must end cleanly.
                deadline_hit = False
                try:
                    child.expect(b"Time is up.", timeout=SPAWN_TIMEOUT)
                except pexpect.TIMEOUT:
                    deadline_hit = True
                if deadline_hit:
                    detail2 = "timer did not end the session with 'Time is up.'"
                else:
                    child.expect(pexpect.EOF, timeout=SPAWN_TIMEOUT)
                    child.close()
                    if child.exitstatus != 0:
                        detail2 = f"timer exit status {child.exitstatus}, expected 0"
            except pexpect.TIMEOUT:
                detail2 = detail2 or "timeout waiting for prompt/timer output"
            finally:
                if child.isalive():
                    child.terminate(force=True)
                    child.close(False)
            report("journey-05b-timer-limit", not detail2, detail2)
        finally:
            shutil.rmtree(home2, ignore_errors=True)
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ----------------------------------------------------------------------
# Journey 6 — hostile input (flag-ON build): no panics, clean exit.
# ----------------------------------------------------------------------

def journey_6(binary):
    home = tempfile.mkdtemp(prefix="lshell-t9-j6-")
    try:
        conf = write_config(
            home,
            BASE_GLOBAL.format(logpath=os.path.join(home, "logs"))
            + "allowed : ['ls', 'echo', 'cd']\n"
            + "forbidden : []\n"
            + "strict : 1\n"
            + "warning_counter : 50\n"
            + "timer : 0\n",
        )
        pre = prompt_re()
        child = spawn(binary, conf, home, cutover=True)
        transcript = b""
        detail = ""
        hostile = [
            b"echo " + b"A" * 4000,                    # oversized line
            b"echo $(echo nested) ;;; &&& ||| `id`",   # metacharacter soup
            b"'''''' unbalanced ' quote \"quote",       # quote chaos
            "echo \u00e9l\u00e9ve \u2713 \u00fcn\u00efc\u00f6d\u00e9".encode(),  # unicode
            b"cd /nonexistent-t9-dir",                 # failing builtin-ish path
        ]
        try:
            child.expect(pre)
            for line in hostile:
                child.sendline(line)
                child.expect(pre, timeout=SPAWN_TIMEOUT)
                transcript += child.before or b""
            child.sendline(b"exit")
            child.expect(pexpect.EOF, timeout=SPAWN_TIMEOUT)
            transcript += child.before or b""
            child.close()
            if child.exitstatus != 0:
                detail = f"'exit' gave status {child.exitstatus}, expected 0"
        except pexpect.TIMEOUT:
            detail = "hostile input hung the session (no prompt returned)"
        except pexpect.EXCEPTION:
            detail = "pty exception during hostile input"
        finally:
            if child.isalive():
                child.terminate(force=True)
                child.close(False)
        for bad in (b"panicked", b"RUST_BACKTRACE", b"stack backtrace"):
            if not detail and bad in transcript:
                detail = f"transcript contains {bad.decode()!r}"
        report("journey-06-hostile-input", not detail, detail)
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ----------------------------------------------------------------------
# Journey 7 — cut-over contract (2026-12-24, board `cutover switch`):
# default build = working shell; stub = --no-default-features only;
# LSHELL_CUTOVER env no longer gates anything.
# ----------------------------------------------------------------------

def run_once(binary, home, cutover_env, config_path=None):
    """Run the binary once; return (stdout, stderr, rc).

    ``config_path``: pass ``--config`` so a real-shell build has a
    config to read (the stub ignores argv entirely). ``exit`` on stdin
    ends a real session cleanly; the stub never reads stdin.
    """
    env = scrubbed_env(home, cutover=cutover_env)
    argv = [binary]
    if config_path:
        argv += ["--config", config_path]
    proc = subprocess.run(
        argv,
        cwd=home,
        env=env,
        input=b"exit\n",
        capture_output=True,
        timeout=SPAWN_TIMEOUT,
    )
    return proc.stdout, proc.stderr, proc.returncode


def journey_7(default_binary, stub_binary):
    home = tempfile.mkdtemp(prefix="lshell-t9-j7-")
    try:
        detail = ""
        conf = write_config(
            home,
            BASE_GLOBAL.format(logpath=os.path.join(home, "logs"))
            + "allowed : ['ls']\n"
            + "forbidden : []\n"
            + "strict : 1\n"
            + "warning_counter : 2\n",
        )

        # 7a. Default build IS the working restricted shell: intro
        # banner, clean exit 0 (the `exit` line ends the session).
        out, _err, rc = run_once(default_binary, home, cutover_env=False, config_path=conf)
        if rc != 0:
            detail = f"7a default build exit {rc}, expected 0"
        elif b"You are in a limited shell" not in out:
            detail = f"7a: default build did not start the shell: {out!r}"

        # 7b. Stub build (--no-default-features): version banner only,
        # exit 0, no takeover.
        if not detail:
            out, _err, rc = run_once(stub_binary, home, cutover_env=False)
            if rc != 0:
                detail = f"7b stub build exit {rc}, expected 0"
            elif b"You are in a limited shell" in out:
                detail = "7b: stub build started the restricted shell"
            elif b"lshell.rs" not in out:
                detail = f"7b: no version banner in stub output {out!r}"

        # 7c. The env can no longer enable the stub.
        if not detail:
            out, _err, rc = run_once(stub_binary, home, cutover_env=True)
            if rc != 0 or b"You are in a limited shell" in out:
                detail = "7c: LSHELL_CUTOVER=1 enabled the stub build"

        # 7d. The env can no longer disable the default shell.
        if not detail:
            out, _err, rc = run_once(default_binary, home, cutover_env=True, config_path=conf)
            if b"You are in a limited shell" not in out:
                detail = "7d: LSHELL_CUTOVER=1 disabled the default shell"

        report("journey-07-cutover-state", not detail, detail)
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ----------------------------------------------------------------------

def main():
    try:
        # Since the cut-over (2026-12-24) the default build IS the shell;
        # the stub needs --no-default-features.
        default_binary = build("default")
        stub_binary = build("stub", no_default=True)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL build: {exc}")
        return 1

    journey_5(default_binary)
    journey_6(default_binary)
    journey_7(default_binary, stub_binary)

    total = 4  # journey 5a/5b, 6, 7
    failed = len(FAILURES)
    print(f"\njourneys 5-7: {total - failed} passed, {failed} failed")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())