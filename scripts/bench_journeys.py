#!/usr/bin/env python3
"""P10 benchmark: time-to-first-prompt, port (cutover build) vs original.

Spawns each binary in a PTY (the journey harness's environment), waits
for the ``<user>:~$`` prompt, sends ``exit``, and measures wall time.
Reports mean/median over N runs each. The original is the pinned-tree
``orig/lshell`` entry point (note: the clone currently sits at the
manifest's master_head_ref, not the porting tag — see the parity report).
"""

import argparse
import getpass
import os
import pexpect
import re
import statistics
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = os.path.join(ROOT, "target", "release", "lshell_rs")
ORIGINAL = "/home/sam/Dropbox/dev/scalland/lshell.rs/orig/lshell/bin/lshell"
CONF = os.path.join(ROOT, "corpus", "cases", "journeys", "lshell-journeys.conf")


def time_to_prompt(argv, runs):
    user = getpass.getuser()
    prompt_re = re.escape(f"{user}:~$")
    times = []
    for _ in range(runs):
        home = tempfile.mkdtemp(prefix="lshell-bench-home-")
        env = os.environ.copy()
        env["HOME"] = home
        env["PWD"] = home
        env["LSHELL_CUTOVER"] = "1"
        start = time.perf_counter()
        child = pexpect.spawn(
            " ".join(argv), cwd=home, env=env, timeout=20, encoding=None
        )
        child.expect(prompt_re, timeout=20)
        times.append(time.perf_counter() - start)
        try:
            child.sendline(b"exit")
            child.expect(pexpect.EOF, timeout=10)
        except Exception:
            pass
        child.close(force=True)
    return times


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=15)
    args = ap.parse_args()

    port_times = time_to_prompt([PORT, "--config", CONF], args.runs)
    orig_times = time_to_prompt(
        ["python3", ORIGINAL, "--config", CONF], args.runs
    )

    for label, times in (("port (cutover build)", port_times), ("original (python)", orig_times)):
        print(
            f"{label}: mean {statistics.mean(times)*1000:.1f} ms, "
            f"median {statistics.median(times)*1000:.1f} ms, "
            f"min {min(times)*1000:.1f} ms, max {max(times)*1000:.1f} ms "
            f"(n={len(times)})"
        )
    speedup = statistics.mean(orig_times) / statistics.mean(port_times)
    print(f"speedup (mean): {speedup:.2f}x")


if __name__ == "__main__":
    main()