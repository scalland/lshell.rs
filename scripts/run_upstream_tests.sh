#!/usr/bin/env bash
# R1a: Run upstream lshell 0.11.1's pytest suite green — it is the parity
# oracle and corpus seed (D-T5). Nothing gets recorded until this passes.
#
# Reproducible from a clean checkout:
#  - Upstream source: orig/ is gitignored (D-T1 pins tag 0.11.1, commit
#    eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf). If the pinned clone is absent,
#    this script shallow-clones it at the tag; if present, it re-pins to the
#    tag and verifies the commit. A mismatch fails loudly (same discipline as
#    scripts/pin_upstream.sh).
#  - Environment: Python 3.12.3 on this host (D-T5 pinned recording
#    environment). The version is asserted; set PYTHON=/path/to/python3.12 to
#    point at a different interpreter (a mismatched version still fails).
#  - Project-local venv at .venv-upstream/ (never global): upstream's
#    requirements.txt (pexpect, pyparsing, hypothesis) plus a pinned pytest.
set -euo pipefail

TAG="0.11.1"
EXPECTED_COMMIT="eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf"
PY_VERSION="3.12.3"          # D-T5: recording environment is pinned to this host's Python
PYTEST_VERSION="8.3.5"       # pinned for reproducibility; bump only with a green re-run

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
UPSTREAM_DIR="$REPO_ROOT/orig/lshell"
VENV_DIR="$REPO_ROOT/.venv-upstream"

# --- interpreter: pinned env per D-T5 --------------------------------------
PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
    echo "error: interpreter '$PY' not found" >&2
    exit 1
fi
ACTUAL_PY="$("$PY" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
if [ "$ACTUAL_PY" != "$PY_VERSION" ]; then
    echo "error: D-T5 pins the recording environment to Python $PY_VERSION; found $ACTUAL_PY via '$PY' (set PYTHON to override)" >&2
    exit 1
fi

# --- upstream source at the pinned tag (D-T1) ------------------------------
if [ ! -d "$UPSTREAM_DIR" ]; then
    echo "bootstrapping upstream clone at tag $TAG into $UPSTREAM_DIR"
    mkdir -p "$REPO_ROOT/orig"
    git clone --quiet --depth 1 --branch "$TAG" \
        https://github.com/ghantoos/lshell "$UPSTREAM_DIR"
elif [ ! -d "$UPSTREAM_DIR/.git" ]; then
    echo "error: $UPSTREAM_DIR exists but is not a git clone; refusing to guess the source" >&2
    exit 1
fi

cd "$UPSTREAM_DIR"
if ! git fetch --quiet --depth 1 origin tag "$TAG"; then
    echo "error: unable to fetch tag $TAG from origin; cannot pin the oracle source" >&2
    exit 1
fi
if ! git checkout --quiet "$TAG"; then
    echo "error: unable to check out tag $TAG" >&2
    exit 1
fi
ACTUAL_COMMIT="$(git rev-parse HEAD)"
if [ "$ACTUAL_COMMIT" != "$EXPECTED_COMMIT" ]; then
    echo "error: tag $TAG resolved to $ACTUAL_COMMIT, expected $EXPECTED_COMMIT; refusing to run tests against a mismatched source" >&2
    exit 1
fi
echo "upstream oracle pinned at $TAG ($ACTUAL_COMMIT)"

# --- project-local venv (never global) ------------------------------------
if [ ! -x "$VENV_DIR/bin/python" ]; then
    echo "creating project-local venv at $VENV_DIR"
    "$PY" -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/pip" install --quiet --disable-pip-version-check \
    -r requirements.txt "pytest==$PYTEST_VERSION"

# --- run the oracle suite --------------------------------------------------
# Run from the upstream root so the in-repo lshell package is importable.
#
# E1 Option A (accepted at intake): the 403-test 0.11.1 suite contains 3
# tests (test_completion.py test_14/15/16) hardwired to the runner's live
# home directory; they cannot pass unmodified on this host. They are
# deselected here and recorded as an explicit parity-coverage gap. Do NOT
# patch them (breaks oracle fidelity) and do NOT re-open the pin (D-T1/D-T8).
echo "running upstream pytest suite (the oracle, D-T5)"
echo "parity-coverage gap (E1 Option A): test_completion.py test_14/15/16 are home-dir-coupled; deselected"
cd "$UPSTREAM_DIR"
SUMMARY="$("$VENV_DIR/bin/python" -m pytest test -q --tb=short \
    --deselect test/test_completion.py::TestFunctions::test_14_path_completion_tilda \
    --deselect test/test_completion.py::TestFunctions::test_15_file_completion_tilda \
    --deselect test/test_completion.py::TestFunctions::test_16_file_completion_with_arg \
    2>&1 | tail -1)"
echo "pytest summary: $SUMMARY"
case "$SUMMARY" in
    "400 passed, 3 deselected"*)
        echo "ORACLE GREEN: 400/400 host-independent tests passed; 3 known gaps noted (E1 Option A)"
        ;;
    *)
        echo "error: oracle suite is NOT green as expected (want '400 passed, 3 deselected'); refusing to treat the corpus as recorded" >&2
        exit 1
        ;;
esac