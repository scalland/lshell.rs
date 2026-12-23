#!/usr/bin/env python3
"""T8: E2E pty journeys 1-4 (gate Q5, part 1) — against the flag-ON build.

Product-manager journeys, driven through a real PTY with pexpect against
the ported interactive restricted shell:

  1. Admin onboarding / login : spawn the shell, observe the intro banner
     and the ``<user>:~$ `` prompt, run an allowed command, exit cleanly
     (exit code 0).
  2. Blocked command          : a command outside the allowed list is
     refused with the EXACT upstream warning text
     (``lshell: forbidden command: "rm"``) plus the warning-counter line
     (``lshell: warning: N violations remaining before session
     termination``); with ``--warning_counter 1`` the second violation
     prints ``lshell: session terminated: warning limit exceeded`` and
     the session exits 1.
  3. Path / home_path denial  : ``ls ~root`` targets a path outside the
     allowed roots -> ``lshell: forbidden path: "/root/"`` + the counter
     line; the home directory itself stays allowed (home_path default).
  4. [default]/[grp:x]/[user] precedence : a ``[<user>]`` section's ``+``
     list edit widens the allowed set; a ``[grp:<name>]`` section for a
     group the session user is NOT a member of does not apply; the
     [default] strict verdicts still hold.

Flag precondition (D3 / D-T6, card round-1 review): these journeys run
against the FLAG-ON build — ``cargo build --release --features cutover``
AND the child spawned with ``LSHELL_CUTOVER=1`` exported (this script
sets it). The default flag-off artifact only prints the version stub;
run against it these assertions fail by design (that is the red run).

Contract with tests/e2e/run_journeys.sh (Q5):
  * ``LSHELL_E2E_BINARY`` : the binary under test (default:
    ``target/release/lshell_rs`` at the repo root — the flag-ON cargo
    output; the runner passes it explicitly).
  * ``LSHELL_E2E_FLAG``   : ``on``/``off`` — informational; the child
    environment is always built here (flag ON for these journeys).
  * Exit 0 when every journey passes, 1 otherwise.

Determinism: each journey runs in a fresh temporary HOME used as both
$HOME and the process cwd (prompt ``<user>:~$ `` and the home-based path
ACL are then caller-independent); SSH-related env vars are scrubbed to
force local mode; configs are generated per journey under the temp dir
(this card owns only the two files under tests/e2e/).
"""

import getpass
import os
import re
import shlex
import shutil
import sys
import tempfile

try:
    import pexpect
except ImportError:  # pragma: no cover - environment guard
    sys.stderr.write("error: pexpect is required for the e2e journeys\n")
    sys.exit(1)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

# The binary under test, set by run_journeys.sh (flag-ON build for these
# journeys). Default matches the runner's flag-ON artifact.
BINARY = os.environ.get(
    "LSHELL_E2E_BINARY", os.path.join(ROOT, "target", "release", "lshell_rs")
)

# Upstream `variables.INTRO` (byte-identical) — asserted in journey 1.
INTRO_LINE1 = "You are in a limited shell."
INTRO_LINE2 = "Type '?' or 'help' to get the list of allowed commands"

# Exact upstream warning texts (messages.py; asserted verbatim).
WARN_PREFIX = "lshell: warning: "
# Upstream pluralizes with the count: "1 violation remaining..." (the
# default counter 2 after one violation) vs "0 violations remaining..."
# (the --warning_counter 1 run); recorded corpus journeys 02/04.
REMAINING_SINGULAR = "violation remaining before session termination"
REMAINING_PLURAL = "violations remaining before session termination"
SESSION_TERMINATED = "lshell: session terminated: warning limit exceeded"

SPAWN_TIMEOUT = 10

USER = getpass.getuser()
# Same prompt convention as corpus/record_journeys.py: "<user>:~$".
PROMPT_RE = re.escape(f"{USER}:~$")


def fail_journey(jid, msg):
    raise AssertionError(f"{jid}: {msg}")


def scrubbed_env(home):
    """Child environment: flag ON (D3/D-T6), pinned HOME/cwd, no SSH noise.

    Mirrors corpus/record_journeys.scrubbed_env plus LSHELL_CUTOVER=1.
    """
    env = os.environ.copy()
    env["HOME"] = home
    env["PWD"] = home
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


BASE_CONFIG = """\
[global]
logpath         : {logpath}
loglevel        : 0

[default]
allowed         : ['ls', 'echo']
forbidden       : []
strict          : 1
warning_counter : 2
"""

PRECEDENCE_CONFIG = """\
[global]
logpath         : {logpath}
loglevel        : 0

[default]
allowed         : ['ls', 'echo']
forbidden       : []
strict          : 1
warning_counter : 2

[grp:{outsider_group}]
allowed         : + ['true']

[{username}]
allowed         : + ['uname']
"""


def write_config(dirpath, template, **kwargs):
    path = os.path.join(dirpath, "lshell-e2e.conf")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(template.format(logpath=os.path.join(dirpath, "logs"), **kwargs))
    return path


class Session:
    """One pty session: spawn, expect helpers, teardown, exit status."""

    def __init__(self, home, config_path, cli_args):
        # `home` is the journey's fresh temp dir, used as both $HOME and
        # the process cwd (and the config's home_path anchor) so the
        # prompt is "<user>:~$ " deterministically.
        self.home = home
        argv = [BINARY, "--config", config_path] + list(cli_args)
        self.child = pexpect.spawn(
            " ".join(shlex.quote(a) for a in argv),
            cwd=self.home,
            env=scrubbed_env(self.home),
            timeout=SPAWN_TIMEOUT,
            encoding="utf-8",
        )
        self.transcript = ""

    def expect(self, pattern, what):
        try:
            self.child.expect(pattern)
            matched = self.child.match
            self.transcript += (self.child.before or "") + (
                matched.group(0) if matched is not None else ""
            )
        except pexpect.EOF:
            self.transcript += self.child.before or ""
            fail_journey(
                self.jid,
                f"EOF while waiting for {what}; transcript so far:\n{self.transcript}",
            )
        except pexpect.TIMEOUT:
            self.transcript += self.child.before or ""
            fail_journey(
                self.jid,
                f"timeout ({SPAWN_TIMEOUT}s) waiting for {what}; "
                f"transcript so far:\n{self.transcript}",
            )

    def expect_prompt(self):
        self.expect(PROMPT_RE, "the lshell prompt")

    def send(self, line):
        self.child.sendline(line)

    def expect_exit(self, expected_code, jid):
        try:
            self.child.expect(pexpect.EOF)
            self.transcript += self.child.before or ""
        except pexpect.TIMEOUT:
            fail_journey(jid, f"session did not reach EOF; transcript:\n{self.transcript}")
        self.child.close(force=False)
        if self.child.exitstatus != expected_code:
            fail_journey(
                jid,
                f"exit status {self.child.exitstatus}, expected {expected_code}; "
                f"transcript:\n{self.transcript}",
            )

    def terminate(self):
        # Kill the child only; the journey's outer finally removes `home`
        # (a journey may run several sessions in the SAME home, e.g.
        # journey 2's two warning-counter runs).
        if self.child.isalive():
            self.child.terminate(force=True)
        self.child.close(force=True)


# ---------------------------------------------------------------------------
# Journey 1 — admin onboarding / login
# ---------------------------------------------------------------------------


def journey_1_login():
    jid = "journey-1-login"
    home = tempfile.mkdtemp(prefix="lshell-e2e-home-")
    try:
        config = write_config(home, BASE_CONFIG)
        s = Session(home, config, [])
        s.jid = jid
        try:
            # Intro banner (both lines, upstream variables.INTRO).
            s.expect(re.escape(INTRO_LINE1), "the intro banner line 1")
            s.expect(re.escape(INTRO_LINE2), "the intro banner line 2")
            s.expect_prompt()
            # An allowed command runs and produces its output. The pty
            # echoes the typed line and the command's stdout prints the
            # same token again — two occurrences prove execution (one
            # would mean the echo only).
            s.send("echo login-ok")
            s.expect("login-ok", "the echoed input line")
            s.expect("login-ok", "the command output line")
            s.expect_prompt()
            # Clean exit.
            s.send("exit")
            s.expect_exit(0, jid)
        finally:
            s.terminate()
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ---------------------------------------------------------------------------
# Journey 2 — blocked command: exact warning text + warning_counter behavior
# ---------------------------------------------------------------------------


def journey_2_blocked_command():
    jid = "journey-2-blocked-command"
    home = tempfile.mkdtemp(prefix="lshell-e2e-home-")
    try:
        config = write_config(home, BASE_CONFIG)

        # (a) default warning_counter 2: first violation warns with
        #     "1 violation remaining"; the session then exits cleanly.
        s = Session(home, config, [])
        s.jid = jid
        try:
            s.expect_prompt()
            s.send("rm -rf /tmp/lshell-e2e-journey-blocked")
            s.expect('lshell: forbidden command: "rm"', "the forbidden-command message")
            s.expect(
                re.escape(WARN_PREFIX + "1 " + REMAINING_SINGULAR),
                "the 1-violation-remaining counter line",
            )
            s.expect_prompt()
            s.send("exit")
            s.expect_exit(0, jid)
        finally:
            s.terminate()

        # (b) --warning_counter 1: first violation warns with "0
        #     violations remaining"; the second terminates the session
        #     with exit code 1.
        s = Session(home, config, ["--warning_counter", "1"])
        s.jid = jid
        try:
            s.expect_prompt()
            s.send("rm journey-violation-one")
            s.expect('lshell: forbidden command: "rm"', "the forbidden-command message")
            s.expect(
                re.escape(WARN_PREFIX + "0 " + REMAINING_PLURAL),
                "the 0-violations-remaining counter line",
            )
            s.expect_prompt()
            s.send("rm journey-violation-two")
            s.expect('lshell: forbidden command: "rm"', "the forbidden-command message")
            s.expect(re.escape(SESSION_TERMINATED), "the session-terminated message")
            s.expect_exit(1, jid)
        finally:
            s.terminate()
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ---------------------------------------------------------------------------
# Journey 3 — path / home_path denial
# ---------------------------------------------------------------------------


def journey_3_path_denial():
    jid = "journey-3-path-denial"
    home = tempfile.mkdtemp(prefix="lshell-e2e-home-")
    try:
        # home_path pinned explicitly to the session home (the option is
        # honoured); the home stays allowed, /root does not.
        config_text = BASE_CONFIG + f"\nhome_path : {home}\n"
        config = write_config(home, config_text)
        s = Session(home, config, [])
        s.jid = jid
        try:
            s.expect_prompt()
            # Positive control: plain `ls` inside the home runs with no
            # warning (home_path allowed by default).
            s.send("ls")
            s.expect_prompt()
            # Denial: ~root is outside the allowed roots.
            s.send("ls ~root")
            s.expect('lshell: forbidden path: "/root/"', "the forbidden-path message")
            s.expect(
                re.escape(WARN_PREFIX + "1 " + REMAINING_SINGULAR),
                "the 1-violation-remaining counter line",
            )
            s.expect_prompt()
            s.send("exit")
            s.expect_exit(0, jid)
        finally:
            s.terminate()
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ---------------------------------------------------------------------------
# Journey 4 — [default] / [grp:x] / [user] precedence
# ---------------------------------------------------------------------------


def journey_4_precedence():
    jid = "journey-4-precedence"
    home = tempfile.mkdtemp(prefix="lshell-e2e-home-")
    try:
        # A group name the session user cannot belong to (fresh temp env,
        # no group membership) — its [grp:x] section must NOT apply.
        config = write_config(
            home,
            PRECEDENCE_CONFIG,
            outsider_group="lshelle2eoutsiders",
            username=USER,
        )
        s = Session(home, config, [])
        s.jid = jid
        try:
            s.expect_prompt()
            # [user] section wins over [default]: `uname` was added via
            # `+` in [<user>] and runs (its output proves execution).
            s.send("uname")
            s.expect("Linux", "the uname output (user section widened allowed)")
            s.expect_prompt()
            # [grp:<outsider>] does NOT apply: `true` (added only in that
            # section) stays forbidden under the [default] strict list.
            s.send("true")
            s.expect('lshell: forbidden command: "true"', "the forbidden-command message")
            s.expect(
                re.escape(WARN_PREFIX + "1 " + REMAINING_SINGULAR),
                "the 1-violation-remaining counter line",
            )
            s.expect_prompt()
            # [default] strict verdicts still hold: rm forbidden.
            s.send("rm journey-precedence-probe")
            s.expect('lshell: forbidden command: "rm"', "the forbidden-command message")
            s.expect_prompt()
            s.send("exit")
            s.expect_exit(0, jid)
        finally:
            s.terminate()
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ---------------------------------------------------------------------------


JOURNEYS = [
    journey_1_login,
    journey_2_blocked_command,
    journey_3_path_denial,
    journey_4_precedence,
]


def main():
    if not os.path.isfile(BINARY) or not os.access(BINARY, os.X_OK):
        sys.stderr.write(
            f"error: binary under test not usable at {BINARY}; run "
            "tests/e2e/run_journeys.sh (it builds the flag-ON artifact)\n"
        )
        return 1

    failures = 0
    for journey in JOURNEYS:
        name = journey.__name__
        try:
            journey()
            print(f"PASS {name}")
        except AssertionError as exc:
            failures += 1
            print(f"FAIL {exc}")
        except Exception as exc:  # pexpect errors, OS errors: also failures
            failures += 1
            print(f"FAIL {journey.__name__}: {exc}")

    if failures:
        print(f"{failures}/{len(JOURNEYS)} journeys failed")
        return 1
    print(f"all {len(JOURNEYS)} journeys passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())