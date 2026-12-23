#!/usr/bin/env bash
#
# D8 startup benchmark — the ONE owner of the startup/overhead benchmark
# (gate Q24 runs this exact path; the Test Lead's dropped T12 duplicate is
# not here).
#
# What it measures
#   1. Startup: process spawn -> banner -> clean exit, via the cheapest
#      non-interactive session (`exit` on stdin). This is the figure the
#      "< 100 ms startup" target refers to.
#   2. Per-command overhead: the same session with 10 `ls` commands piped
#      in; overhead = (mean(10-cmd) - mean(exit-only)) / 10, for each
#      binary, so the Rust figure and the Python figure are directly
#      comparable.
#
# Artifact hygiene (round-3 review)
#   The script builds and asserts the DEFAULT flag-off artifact itself
#   first (cargo build --release, then copy target/release/lshell_rs to
#   target/release/lshell.rs), so it can never measure a stale binary.
#   The flag-ON build (cargo build --release --features cutover) is
#   rebuilt separately and used for the interactive-shell benchmarks with
#   LSHELL_CUTOVER=1 — the default artifact is never reused for those.
#
# PASS criteria (round-3 review, aligned to the goals)
#   - per-command overhead no worse than the Python original, AND
#   - startup mean <= the Python original's mean.
#   A startup mean above 100 ms is FLAGGED as a known gap, not a failure.
#
# Usage: bash tests/bench/startup_bench.sh   (from anywhere)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

DEFAULT_BIN="target/release/lshell.rs"     # default flag-off artifact
FLAGON_BIN="target/release/lshell_rs"      # flag-on build (cutover)
PY_BIN="orig/lshell/bin/lshell"            # pinned Python original
CONF="tests/bench/bench.conf"
N_CMD=10                                   # commands in the overhead probe

EVIDENCE_DIR="corpus/bench"
mkdir -p "$EVIDENCE_DIR"
EVIDENCE="$EVIDENCE_DIR/startup-bench-$(date +%Y%m%d-%H%M%S).txt"

# Scrub the env the corpus recorders scrub, so neither side sees session
# contamination (LSHELL_ARGS would re-inject CLI args into both shells).
unset SSH_CLIENT SSH_TTY SSH_CONNECTION SSH_ORIGINAL_COMMAND \
      LSHELL_ARGS LSHELL_SESSION_ID LPS1 2>/dev/null || true

# stdin fixtures: one is the exit-only session (startup), the other runs
# N_CMD `ls` commands then exits (the per-command probe). Identical bytes
# feed both binaries, so the arms are directly comparable.
IN_STARTUP="$(mktemp)"
IN_OPS="$(mktemp)"
HYPER_JSON="$(mktemp --suffix=.json)"
trap 'rm -f "$IN_STARTUP" "$IN_OPS" "$HYPER_JSON"' EXIT
printf 'exit\n' > "$IN_STARTUP"
{ for _ in $(seq "$N_CMD"); do echo ls; done; echo exit; } > "$IN_OPS"

echo "== D8: building and asserting the DEFAULT flag-off artifact =="
cargo build --release
cp -f target/release/lshell_rs "$DEFAULT_BIN"
stub_out="$(printf 'exit\n' | timeout 10 "./$DEFAULT_BIN" 2>&1)" || true
case "$stub_out" in
    "lshell.rs 0.11.1"*) : ;;
    *) echo "error: default artifact is not the flag-off stub:" \
         "$stub_out" >&2; exit 2 ;;
esac
echo "   default artifact OK (flag-off stub, exit 0)"

echo "== D8: building the flag-on binary (cutover feature) =="
cargo build --release --features cutover

echo "== D8: running hyperfine (startup + per-command probe) =="
hyperfine \
    --export-json "$HYPER_JSON" \
    --warmup 10 \
    --runs 100 \
    --command-name "lshell.rs (flag-on) startup" "sh -c 'env LSHELL_CUTOVER=1 $FLAGON_BIN --config $CONF < $IN_STARTUP'" \
    --command-name "lshell.rs (flag-on) ${N_CMD} cmds" "sh -c 'env LSHELL_CUTOVER=1 $FLAGON_BIN --config $CONF < $IN_OPS'" \
    --command-name "python lshell startup" "sh -c 'python3 $PY_BIN --config $CONF < $IN_STARTUP'" \
    --command-name "python lshell ${N_CMD} cmds" "sh -c 'python3 $PY_BIN --config $CONF < $IN_OPS'" \
    2>&1 | tee "$EVIDENCE"

echo "== D8: evaluating SLO bars =="
python3 - "$HYPER_JSON" "$EVIDENCE" "$N_CMD" <<'PY'
import json, sys

data = json.load(open(sys.argv[1]))
evidence_path = sys.argv[2]
n_cmd = int(sys.argv[3])
res = {r["name"]: r for r in data["results"]}

def mean_s(r):
    # hyperfine >= 2.0 exports summary.time_wall_clock.mean; older versions
    # export a top-level "mean". Support both so the gate works on any host.
    if "mean" in r:
        return float(r["mean"])
    return float(r["summary"]["time_wall_clock"]["mean"])

rs_start = mean_s(res["lshell.rs (flag-on) startup"])
rs_ops   = mean_s(res[f"lshell.rs (flag-on) {n_cmd} cmds"])
py_start = mean_s(res["python lshell startup"])
py_ops   = mean_s(res[f"python lshell {n_cmd} cmds"])

rs_over = (rs_ops - rs_start) / n_cmd
py_over = (py_ops - py_start) / n_cmd

lines = [
    "",
    "== D8 SLO evaluation ==",
    f"startup  rust {rs_start*1000:7.2f} ms   python {py_start*1000:7.2f} ms",
    f"{n_cmd} cmds  rust {rs_ops*1000:7.2f} ms   python {py_ops*1000:7.2f} ms",
    f"per-cmd  rust {rs_over*1000:7.2f} ms   python {py_over*1000:7.2f} ms",
]

ok_startup = rs_start <= py_start
ok_over    = rs_over <= py_over
if rs_start > 0.100:
    lines.append("KNOWN GAP: startup mean > 100 ms target (flagged, not a failure)")
lines.append(f"startup  <= python mean : {'PASS' if ok_startup else 'FAIL'}")
lines.append(f"overhead <= python      : {'PASS' if ok_over else 'FAIL'}")
verdict = "PASS" if (ok_startup and ok_over) else "FAIL"
lines.append(f"D8 verdict: {verdict}")
text = "\n".join(lines)
print(text)
with open(evidence_path, "a") as fh:
    fh.write(text + "\n")
sys.exit(0 if verdict == "PASS" else 1)
PY