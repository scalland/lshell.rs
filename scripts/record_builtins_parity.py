#!/usr/bin/env python3
"""P8: record the builtins parity corpus against the pinned Python original.

Observable interface for this unit (a function-level port of upstream
``lshell.utils.handle_builtin_command`` + ``lshell/builtincmd.py`` at tag
0.11.1, commit eb1b1362):

    (full_command, executable, argument, conf, history, jobs, env) ->
        (retcode, stdout, stderr, env-delta, oldpwd, log events,
         delegate/exited marker, remaining job commands)

Each case runs in a fresh ``python3`` subprocess (env isolation for the
export/source cases); fds 1/2 are redirected to temp files around the call
so child output (the ``ls`` delegation to ``exec_cmd``) is captured too,
exactly like the P7 executor recorder.

Porting source discipline (D-T1/D-T5): the upstream tree is the pinned clone
in ``orig/lshell`` (override with LSHELL_UPSTREAM_DIR); recording runs on
this host only. Sandbox paths are tokenised as ``<ROOT>`` so the Rust replay
harness can re-create the same structure under its own temp dir.

Usage (from the repo/worktree root):
    python3 scripts/record_builtins_parity.py            # writes corpus/builtins_parity.jsonl
    python3 scripts/record_builtins_parity.py --dry-run  # print cases, write nothing
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# orig/ is gitignored (D-T1); in a worktree the pinned clone lives in the main
# checkout. Override with LSHELL_UPSTREAM_DIR when running from a worktree.
UPSTREAM_CLONE = os.environ.get(
    "LSHELL_UPSTREAM_DIR", os.path.join(REPO_ROOT, "orig", "lshell")
)
CORPUS_PATH = os.path.join(REPO_ROOT, "corpus", "builtins_parity.jsonl")

DRIVER = r'''
import json, os, sys, tempfile

case = json.load(sys.stdin)
upstream = os.environ["LSHELL_P8_UPSTREAM"]
sys.path.insert(0, upstream)
from lshell import builtincmd, utils  # noqa: E402

# --- per-case process setup -------------------------------------------------
for key, value in case.get("env_set", {}).items():
    os.environ[key] = value

root = case["root"]
conf = {
    "oldpwd": case["conf"].get("oldpwd", root),
    "home_path": case["conf"].get("home_path", os.path.join(root, "home")),
    "promptprint": "",
    "history_file": case["conf"].get("history_file", os.path.join(root, "hist")),
    "path": case["conf"].get("path", ["", ""]),
    "sudo_commands": case["conf"].get("sudo_commands", []),
    "disable_exit": 0,
    "prompt": "%u",
}

import readline
for line in case.get("history", []):
    readline.add_history(line)

class FakeJob:
    def __init__(self, command, returncode, timed_out):
        self.args = [command]
        self.returncode = returncode
        self.pid = 0
        self.lshell_cmd = command
        self.lshell_timeout_triggered = timed_out
        self.lshell_timeout_timer = None
    def poll(self):
        return self.returncode
    def wait(self):
        return self.returncode

for job in case.get("jobs", []):
    builtincmd.BACKGROUND_JOBS.append(
        FakeJob(job["command"], job.get("returncode"), job.get("timed_out", False))
    )

class ShimLog:
    def __init__(self):
        self.events = []
    def error(self, msg):
        self.events.append(["error", msg])
    def critical(self, msg):
        self.events.append(["critical", msg])

class ShimContext:
    """The dispatch boundary: do_help/do_lshow/do_exit are cmdstack methods
    (the shellcmd card's parity scope). We record the delegation and stop —
    do_exit's sys.exit(0) is reproduced so the 'exited' marker is honest."""
    def __init__(self, conf):
        self.conf = conf
        self.log = ShimLog()
        self.delegates = []
    def do_help(self, arg=None):
        self.delegates.append("help")
    def do_lshow(self, arg=None):
        self.delegates.append("lshow")
    def do_exit(self, arg=None):
        self.delegates.append("exit")
        raise SystemExit(0)

shim = ShimContext(conf)

# Every case runs inside its sandbox: the recorded paths (and the lpath
# "Current directory" line) then stay deterministic under tokenisation.
os.chdir(root)

env_before = dict(os.environ)
out_path = tempfile.TemporaryFile()
err_path = tempfile.TemporaryFile()
saved = (os.dup(1), os.dup(2))
retcode = 0
exited = False
try:
    os.dup2(out_path.fileno(), 1)
    os.dup2(err_path.fileno(), 2)
    kind = case["kind"]
    try:
        if kind == "dispatch":
            retcode, _conf = utils.handle_builtin_command(
                case["full_command"], case["executable"], case["argument"], shim
            )
        elif kind == "lpath":
            retcode = builtincmd.cmd_lpath(conf)
        elif kind == "lsudo":
            retcode = builtincmd.cmd_lsudo(conf)
        elif kind == "checkjobs":
            builtincmd.check_background_jobs()
            retcode = 0
    except SystemExit as excp:
        # do_exit's sys.exit(0): the exit semantics belong to shellcmd's
        # do_exit; here we record the delegation boundary honestly.
        exited = True
        retcode = 0 if excp.code in (0, None) else int(excp.code)
    # Flush the Python-level buffers into the redirected fds so the temp
    # files hold exactly what the call emitted.
    sys.stdout.flush()
    sys.stderr.flush()
finally:
    os.dup2(saved[0], 1)
    os.dup2(saved[1], 2)
    for fd in saved:
        os.close(fd)

out_path.seek(0)
err_path.seek(0)
stdout = out_path.read().decode("utf-8", "replace")
stderr = err_path.read().decode("utf-8", "replace")

# env delta: what the builtin changed relative to the post-setup env
env_delta = {}
for key, value in os.environ.items():
    if env_before.get(key) != value:
        env_delta[key] = value
for key in env_before:
    if key not in os.environ:
        env_delta[key] = None

result = {
    "retcode": retcode,
    "stdout": stdout,
    "stderr": stderr,
    "env_delta": env_delta,
    "oldpwd": str(conf.get("oldpwd", "")),
    "log_events": shim.log.events,
    "delegates": shim.delegates,
    "exited": exited,
    "remaining_jobs": [j.lshell_cmd for j in builtincmd.BACKGROUND_JOBS],
}
sys.stderr.write(json.dumps(result))
'''


def sandbox_structure(root):
    """The standard per-case sandbox: home/, dir/{alpha,beta}, afile, dga/,
    dgb/, xga/, env file. Mirrored by the Rust harness."""
    os.makedirs(os.path.join(root, "home"), exist_ok=True)
    os.makedirs(os.path.join(root, "dir", "alpha"), exist_ok=True)
    os.makedirs(os.path.join(root, "dir", "beta"), exist_ok=True)
    os.makedirs(os.path.join(root, "dga"), exist_ok=True)
    os.makedirs(os.path.join(root, "dgb"), exist_ok=True)
    os.makedirs(os.path.join(root, "xga"), exist_ok=True)
    with open(os.path.join(root, "afile"), "w", encoding="utf-8") as handle:
        handle.write("x")
    with open(os.path.join(root, "envfile"), "w", encoding="utf-8") as handle:
        handle.write("# comment\n\nexport LSHELL_P8_SRC=sv\nexport LD_PRELOAD=evil\n")


def cases():
    """The recorded inputs (id, kind, exe, arg, full, conf, env, history,
    jobs) — every 0.11.1 builtin with valid and malformed arguments."""
    root = "<ROOT>"
    c = [
        # cd: valid, missing, dash, empty, quotes, tilde, glob, leading-star, file
        ("cd-relative", "dispatch", "cd", "dir", "cd dir", {"oldpwd": root + "/home"}, {}, [], [], {}),
        ("cd-missing", "dispatch", "cd", "no-such-dir", "cd no-such-dir", {}, {}, [], [], {}),
        ("cd-dash", "dispatch", "cd", "-", "cd -", {"oldpwd": root + "/dir"}, {}, [], [], {}),
        ("cd-empty-home", "dispatch", "cd", "", "cd", {}, {}, [], [], {}),
        ("cd-quoted", "dispatch", "cd", "'dir'", "cd 'dir'", {}, {}, [], [], {}),
        ("cd-tilde", "dispatch", "cd", "~", "cd ~", {}, {"HOME": root}, [], [], {}),
        ("cd-glob-first-dir", "dispatch", "cd", "d*", "cd d*", {}, {}, [], [], {}),
        ("cd-leading-star-no-glob", "dispatch", "cd", "*ga", "cd *ga", {}, {}, [], [], {}),
        ("cd-to-file", "dispatch", "cd", "afile", "cd afile", {}, {}, [], [], {}),
        # export: valid, forbidden, bashfunc, bare, no-eq, malformed
        ("export-set", "dispatch", "export", "LSHELL_P8_C1=hello", "export LSHELL_P8_C1=hello", {}, {}, [], [], {}),
        ("export-forbidden", "dispatch", "export", "LD_PRELOAD=evil", "export LD_PRELOAD=evil", {}, {}, [], [], {}),
        ("export-bashfunc", "dispatch", "export", "BASH_FUNC_x%%=y", "export BASH_FUNC_x%%=y", {}, {}, [], [], {}),
        ("export-bare", "dispatch", "export", "", "export", {}, {}, [], [], {}),
        ("export-no-equals", "dispatch", "export", "NOEQ", "export NOEQ", {}, {}, [], [], {}),
        ("export-malformed-quote", "dispatch", "export", '"unterminated', 'export "unterminated', {}, {}, [], [], {}),
        # source: valid(+forbidden), missing, quoted path
        ("source-exports", "dispatch", "source", root + "/envfile", "source " + root + "/envfile", {}, {}, [], [], {}),
        ("source-missing", "dispatch", "source", root + "/no-env", "source " + root + "/no-env", {}, {}, [], [], {}),
        ("source-quoted", "dispatch", "source", "'" + root + "/envfile'", "source '" + root + "/envfile'", {}, {}, [], [], {}),
        # history: ok, write-fail
        ("history-print", "dispatch", "history", "", "history", {}, {}, ["alpha", "beta"], [], {}),
        ("history-write-fail", "dispatch", "history", "", "history", {"history_file": root}, {}, ["x"], [], {}),
        # ls: through the executor (full line runs)
        ("ls-lists-sandbox", "dispatch", "ls", "", "ls", {}, {}, [], [], {}),
        # fg/bg/jobs: empty table and fake jobs
        ("fg-empty", "dispatch", "fg", "", "fg", {}, {}, [], [], {}),
        ("fg-invalid-id", "dispatch", "fg", "abc", "fg abc", {}, {}, [], [], {}),
        ("fg-out-of-range", "dispatch", "fg", "9", "fg 9", {}, {}, [], [], {}),
        ("fg-finished-job", "dispatch", "fg", "1", "fg 1", {}, {}, [], [{"command": "done", "returncode": 0}], {}),
        ("bg-unsupported", "dispatch", "bg", "", "bg", {}, {}, [], [], {}),
        ("jobs-empty", "dispatch", "jobs", "", "jobs", {}, {}, [], [], {}),
        ("jobs-one-running", "dispatch", "jobs", "", "jobs", {}, {}, [], [{"command": "sleep 5"}], {}),
        ("jobs-two-running", "dispatch", "jobs", "", "jobs", {}, {}, [], [{"command": "a"}, {"command": "b"}], {}),
        # clear + delegation boundary
        ("clear-fallthrough", "dispatch", "clear", "", "clear", {}, {}, [], [], {}),
        ("help-delegate", "dispatch", "help", "", "help", {}, {}, [], [], {}),
        ("lshow-delegate", "dispatch", "lshow", "sudo", "lshow sudo", {}, {}, [], [], {}),
        ("exit-delegate", "dispatch", "exit", "", "exit", {}, {}, [], [], {}),
        # lpath / lsudo policy views
        ("lpath-basic", "lpath", "lshow", "", "lshow", {"path": ["/tmp|/usr", "/tmp/x"]}, {}, [], [], {}),
        ("lpath-empty", "lpath", "lshow", "", "lshow", {}, {}, [], [], {}),
        ("lsudo-disabled", "lsudo", "lshow", "", "lshow", {}, {}, [], [], {}),
        ("lsudo-enabled", "lsudo", "lshow", "", "lshow", {"sudo_commands": ["systemctl", "apt"]}, {}, [], [], {}),
        # check_background_jobs completion lines
        ("checkjobs-mixed", "checkjobs", "jobs", "", "jobs", {}, {}, [], [
            {"command": "ok", "returncode": 0},
            {"command": "bad", "returncode": 1},
            {"command": "interrupted", "returncode": -2},
            {"command": "slept", "returncode": -9, "timed_out": True},
            {"command": "running"},
        ], {}),
    ]
    names = [
        "id", "kind", "executable", "argument", "full_command", "conf",
        "env_set", "history", "jobs", "_unused",
    ]
    return [dict(zip(names, row)) for row in c]


def run_case(case, upstream_dir):
    """Run one case in a fresh subprocess; return the recorded result."""
    root = tempfile.mkdtemp(prefix="lshell-p8-rec-")
    sandbox_structure(root)
    def sub(value):
        if isinstance(value, str):
            return value.replace("<ROOT>", root)
        if isinstance(value, list):
            return [sub(item) for item in value]
        return value

    payload = dict(case)
    payload["root"] = root
    payload["conf"] = {k: sub(v) for k, v in case["conf"].items()}
    payload["env_set"] = {k: sub(v) for k, v in case["env_set"].items()}
    for key in ("full_command", "argument"):
        if isinstance(payload.get(key), str):
            payload[key] = payload[key].replace("<ROOT>", root)
    env = dict(os.environ)
    env["LSHELL_P8_UPSTREAM"] = upstream_dir
    proc = subprocess.run(
        [sys.executable, "-c", DRIVER],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"driver failed for {case['id']}: {proc.stderr.decode()[-2000:]}"
        )
    result = json.loads(proc.stderr.decode())
    # Tokenise the sandbox root so the harness can replay under its own.
    def tokenise(value):
        if isinstance(value, str):
            return value.replace(root, "<ROOT>")
        if isinstance(value, list):
            return [tokenise(item) for item in value]
        if isinstance(value, dict):
            return {tokenise(k): tokenise(v) for k, v in value.items()}
        return value

    result = {key: tokenise(value) for key, value in result.items()}
    return result


def bench_original(iters=200_000):
    """P8 gate: time the original's dispatch on the same operations the
    Rust bench example (examples/bench_builtins.rs) measures. Same host,
    D-T5. Run: python3 scripts/record_builtins_parity.py --bench"""
    import timeit

    sys.path.insert(0, UPSTREAM_CLONE)
    from lshell import utils  # noqa: E402

    conf = {
        "oldpwd": "/tmp",
        "home_path": "/tmp",
        "promptprint": "",
        "history_file": "/tmp/lshell-p8-bench-hist",
        "path": ["", ""],
        "sudo_commands": [],
        "disable_exit": 0,
        "prompt": "%u",
    }

    class ShimLog:
        def events(self):
            return []

        def error(self, msg):
            pass

        def critical(self, msg):
            pass

    class ShimContext:
        def __init__(self):
            self.conf = conf
            self.log = ShimLog()

        def do_help(self, arg=None):
            pass

        def do_lshow(self, arg=None):
            pass

        def do_exit(self, arg=None):
            pass

    shim = ShimContext()
    # Redirect at the Python level (the fd-level dup2 dance would race
    # sys.stdout's buffer and lose/leak lines).
    real_stdout = sys.stdout
    sys.stdout = open(os.devnull, "w")
    results = []
    try:
        for name, full, exe, arg in [
            ("dispatch clear (fall-through no-op)", "clear", "clear", ""),
            ("dispatch fg (empty table, message path)", "fg", "fg", ""),
            ("dispatch export (bare, shlex split)", "export", "export", ""),
            ("dispatch lshow (delegation boundary)", "lshow", "lshow", ""),
        ]:
            elapsed = timeit.timeit(
                lambda: utils.handle_builtin_command(full, exe, arg, shim),
                number=iters,
            )
            results.append(f"{name}: {iters} ops in {elapsed:.3}s → {iters / elapsed:.0f} ops/s")
    finally:
        sys.stdout.close()
        sys.stdout = real_stdout
    for line in results:
        print(line)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--bench",
        action="store_true",
        help="time the original's dispatch (P8 benchmark gate)",
    )
    args = parser.parse_args()

    if args.bench:
        bench_original()
        return

    case_list = cases()
    if args.dry_run:
        for case in case_list:
            print(case["id"], case["kind"], repr(case["full_command"]))
        return

    records = []
    for case in case_list:
        expect = run_case(case, UPSTREAM_CLONE)
        record = {
            "id": case["id"],
            "kind": case["kind"],
            "executable": case["executable"],
            "argument": case["argument"],
            "full_command": case["full_command"],
            "conf": case["conf"],
            "env_set": case["env_set"],
            "history": case["history"],
            "jobs": case["jobs"],
            "expect": expect,
        }
        records.append(record)
        print(f"recorded {record['id']}: retcode={expect['retcode']}")

    with open(CORPUS_PATH, "w", encoding="utf-8") as corpus:
        for record in records:
            corpus.write(json.dumps(record) + "\n")
    print(f"\nwrote {len(records)} cases to {CORPUS_PATH}")


if __name__ == "__main__":
    main()