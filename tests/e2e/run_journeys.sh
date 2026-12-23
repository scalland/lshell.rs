#!/usr/bin/env bash
# Q5 gate runner — the PM journeys via pty (tests/e2e/journeys_*.py).
#
# Discovery (T8 round-1 review): EVERY tests/e2e/journeys_*.py is run, so
# journeys added by any card (T9's 5-7) wire into gate Q5 automatically.
# Per-file contract:
#   LSHELL_E2E_BINARY : the binary under test (set by this runner);
#   LSHELL_E2E_FLAG   : "on"/"off" — informational; each journey file
#                       builds the child environment itself.
#
# Flag precondition (T8 round-1 review, D3 / D-T6): the interactive
# journeys (1-4 here; 5-6 when T9 lands) run against the FLAG-ON build —
# `cargo build --release --features cutover` AND the child spawned with
# `LSHELL_CUTOVER=1` exported (the journey files do this). The default
# flag-off artifact only prints the version stub; interactive assertions
# fail against it by design.
#
# Ordering (T8 round-3 review): journey 7 (the flag-OFF stub journey, T9)
# runs FIRST against the default artifact `target/release/lshell.rs`,
# BEFORE the flag-ON build overwrites `target/release/lshell_rs`, so no
# journey can consume an overwritten binary. The flag-ON build output is
# used directly as `target/release/lshell_rs`; the flag-off artifact
# `target/release/lshell.rs` is never overwritten here.
#
# Usage: bash tests/e2e/run_journeys.sh   (from anywhere; Q5 command)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

DEFAULT_BIN="target/release/lshell.rs"
FLAGON_BIN="target/release/lshell_rs"

# The default (flag-off) artifact: build once via the documented build
# step if missing (cargo cache is shared; this is a no-op when present).
if [[ ! -x "$DEFAULT_BIN" ]]; then
    echo "== building default artifact ($DEFAULT_BIN)"
    cargo build --release
    cp -f target/release/lshell_rs "$DEFAULT_BIN"
fi

shopt -s nullglob
journey_files=(tests/e2e/journeys_*.py)
if (( ${#journey_files[@]} == 0 )); then
    echo "error: no tests/e2e/journeys_*.py found" >&2
    exit 1
fi

failures=0
run_journey() {
    local file="$1" flag="$2" bin="$3"
    echo "== running $file (flag=$flag, binary=$bin)"
    if LSHELL_E2E_BINARY="$ROOT/$bin" LSHELL_E2E_FLAG="$flag" \
        python3 "$file"; then
        echo "== PASS $file"
    else
        echo "== FAIL $file" >&2
        failures=$((failures + 1))
    fi
}

# 1) Journey 7 first, against the DEFAULT (flag-off) artifact — before
#    the flag-ON build can overwrite anything (round-3 ordering).
ran_seven=0
for f in "${journey_files[@]}"; do
    case "$(basename "$f")" in
        journeys_7*)
            ran_seven=1
            run_journey "$f" off "$DEFAULT_BIN"
            ;;
    esac
done
if (( ran_seven == 0 )); then
    echo "== note: no journeys_7*.py yet (T9 pending); flag-off run skipped"
fi

# 2) The flag-ON build for the remaining journeys (documented
#    precondition above).
echo "== building flag-ON artifact (--features cutover)"
cargo build --release --features cutover

for f in "${journey_files[@]}"; do
    case "$(basename "$f")" in
        journeys_7*) ;;
        *) run_journey "$f" on "$FLAGON_BIN" ;;
    esac
done

if (( failures > 0 )); then
    echo "Q5: $failures journey file(s) failed" >&2
    exit 1
fi
echo "Q5: all journey files passed"