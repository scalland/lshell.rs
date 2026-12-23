#!/usr/bin/env python3
"""P7: record the executor parity corpus against the pinned Python original.

Observable interface for this unit (a function-level port of upstream
``lshell.utils.exec_cmd`` at tag 0.11.1, commit eb1b1362):

    (cmd, limits, extra_env, env overrides) -> (retcode, stdout, stderr)

For every case the original's ``exec_cmd`` runs in-process; fds 1/2 are
redirected to temp files around the call so the child bash's own output is
captured too (the child inherits the process fds, so Python-level redirection
alone would miss it). The recorded truth is what the *process* emitted:
retcode, stdout bytes, stderr bytes.

Porting source discipline (D-T1/D-T5): the upstream tree is extracted with
``git archive`` from the pinned commit of ``orig/lshell`` into a temp dir —
the clone is never checked out or modified. Recording runs on this host only.

Usage (from the repo/worktree root):
    python3 scripts/record_executor_parity.py            # writes corpus/executor_parity.jsonl
    python3 scripts/record_executor_parity.py --dry-run  # print cases, write nothing
"""

import argparse
import json
import os
import resource
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# orig/ is gitignored (D-T1); in a worktree the pinned clone lives in the main
# checkout. Override with LSHELL_UPSTREAM_DIR when running from a worktree.
UPSTREAM_CLONE = os.environ.get(
    "LSHELL_UPSTREAM_DIR", os.path.join(REPO_ROOT, "orig", "lshell")
)
PINNED_COMMIT = "eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf"  # tag 0.11.1 (D-T1)
CORPUS_PATH = os.path.join(REPO_ROOT, "corpus", "executor_parity.jsonl")

# max_processes used by the rlimit case: lowering the (soft, hard) NPROC pair
# is permitted for non-privileged users and stays far below any load on this
# host (D-T5 recording environment).
PARITY_NPROC = 4095


def cases():
    """(id, cmd, limits, extra_env, env_set) — the recorded inputs."""
    return [
        ("echo-hello", "echo hello", {}, {}, {}),
        ("exit-42", "exit 42", {}, {}, {}),
        ("false", "false", {}, {}, {}),
        (
            "not-found",
            "lshell_parity_no_such_command",
            {},
            {},
            {},
        ),
        (
            "stderr-passthrough",
            "echo out; echo err >&2",
            {},
            {},
            {},
        ),
        (
            "timeout-1s-kills",
            "sleep 5",
            {"command_timeout": 1},
            {},
            {},
        ),
        (
            "timeout-2s-message",
            "sleep 3",
            {"command_timeout": 2},
            {},
            {},
        ),
        (
            "timeout-not-exceeded",
            "sleep 0.2; echo done",
            {"command_timeout": 1},
            {},
            {},
        ),
        (
            "max-processes-applied",
            "grep 'Max processes' /proc/self/limits",
            {"max_processes": PARITY_NPROC},
            {},
            {},
        ),
        (
            "new-session",
            'test "$(ps -o sid= -p $$ | tr -d \' \')" = "$$" && echo same-session || echo mismatch',
            {},
            {},
            {},
        ),
        (
            "bash-env-stripped",
            'echo "[${BASH_ENV}]"',
            {},
            {},
            {"BASH_ENV": "/tmp/parity-evil-env"},
        ),
        (
            "env-stripped",
            'echo "[${ENV}]"',
            {},
            {},
            {"ENV": "/tmp/parity-evil-env"},
        ),
        (
            "extra-env-merged",
            "echo $LSHELL_PARITY_VAR",
            {},
            {"LSHELL_PARITY_VAR": "parity-value"},
            {},
        ),
    ]


def extract_pinned_tree():
    """git archive the pinned commit into a temp dir; never touch the clone."""
    tmp = tempfile.mkdtemp(prefix="lshell-p7-upstream-")
    archive = subprocess.run(
        ["git", "-C", UPSTREAM_CLONE, "archive", PINNED_COMMIT],
        capture_output=True,
        check=True,
    ).stdout
    tar = subprocess.run(["tar", "-x", "-C", tmp], input=archive, check=True)
    assert tar.returncode == 0
    return tmp


def run_case_upstream(cmd, limits, extra_env, env_set, upstream_dir):
    """Run the original exec_cmd in-process; capture process-level output."""
    sys.path.insert(0, upstream_dir)
    # Import fresh so repeated cases in one process see a clean module state.
    for mod in [m for m in sys.modules if m == "lshell" or m.startswith("lshell.")]:
        del sys.modules[mod]
    from lshell import utils  # noqa: E402  (path set above)

    saved_env = {}
    for key, value in env_set.items():
        saved_env[key] = os.environ.get(key)
        os.environ[key] = value
    if extra_env:
        # exec_cmd merges extra_env onto a copy of os.environ; setting them in
        # the process env too keeps the recorded input identical to a shell
        # that had them exported (the merge is then a no-op overlay).
        for key, value in extra_env.items():
            saved_env.setdefault(key, os.environ.get(key))
            os.environ[key] = value

    out_path = tempfile.TemporaryFile()
    err_path = tempfile.TemporaryFile()
    saved_fds = (os.dup(1), os.dup(2))
    retcode = None
    try:
        os.dup2(out_path.fileno(), 1)
        os.dup2(err_path.fileno(), 2)
        conf = {
            "command_timeout": limits.get("command_timeout", 0),
            "max_processes": limits.get("max_processes", 0),
        }
        retcode = utils.exec_cmd(cmd, background=False, extra_env=extra_env or None,
                                 conf=conf, log=None)
    finally:
        os.dup2(saved_fds[0], 1)
        os.dup2(saved_fds[1], 2)
        for fd in saved_fds:
            os.close(fd)
        for key, old in saved_env.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old

    out_path.seek(0)
    err_path.seek(0)
    stdout = out_path.read().decode("utf-8", "surrogateescape")
    stderr = err_path.read().decode("utf-8", "surrogateescape")
    out_path.close()
    err_path.close()
    return {"retcode": retcode, "stdout": stdout, "stderr": stderr}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    upstream_dir = extract_pinned_tree()
    try:
        records = []
        for case_id, cmd, limits, extra_env, env_set in cases():
            observed = run_case_upstream(cmd, limits, extra_env, env_set, upstream_dir)
            records.append({
                "id": case_id,
                "cmd": cmd,
                "limits": limits,
                "extra_env": extra_env,
                "env_set": env_set,
                "expect": observed,
            })
            print(f"recorded {case_id}: retcode={observed['retcode']!r} "
                  f"stdout={observed['stdout']!r} stderr={observed['stderr']!r}")
    finally:
        import shutil
        shutil.rmtree(upstream_dir, ignore_errors=True)

    if args.dry_run:
        print(f"(dry run: {len(records)} cases, corpus not written)")
        return

    os.makedirs(os.path.dirname(CORPUS_PATH), exist_ok=True)
    with open(CORPUS_PATH, "w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    print(f"wrote {len(records)} cases to {CORPUS_PATH}")


if __name__ == "__main__":
    main()