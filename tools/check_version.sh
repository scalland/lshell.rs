#!/usr/bin/env bash
# Validate the repo-root VERSION file and print the version on stdout.
#
# Single implementation: the release workflow calls this instead of inlining a
# regex into YAML, so the rule can be exercised by tests locally.
#
# Semver 2.0.0: MAJOR.MINOR.PATCH with numeric fields and no leading zeros,
# optionally followed by -prerelease and/or +build metadata.
#
# NOTE: this must stay POSIX ERE. `\d` is NOT a digit class in `grep -E` (GNU
# grep treats it as a literal `d`), which silently rejects every valid version.
#
# Provenance mode (card D45): `tools/check_version.sh --provenance <binary>`
# asserts that an already-built binary reports THIS tree's VERSION *and* THIS
# tree's git HEAD, so a gate can never certify a stale artifact. The 0.2.0
# release gated a tree, bumped VERSION and tagged while the binary on disk had
# been built before the bump: `zoptimizer version` printed 0.1.1 (and a commit
# from before the bump) and the gate was happy, because it only asked whether a
# file existed at a hardcoded path. Options:
#   --expect-version V   expected version  (default: <repo>/VERSION)
#   --expect-commit SHA  expected commit   (default: git HEAD of <repo>, 12 chars)
#   --repo DIR           the tree the binary must have come from (default: ..)
# Exit 0 only when both match; every mismatch names what the binary says and
# what the tree says.
set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"

usage_error() {
    echo "error: $*" >&2
    exit 2
}

# `--provenance <binary> [--expect-version V] [--expect-commit SHA] [--repo DIR]`
provenance() {
    local binary="" expect_version="" expect_commit=""
    local repo="$script_dir/.."

    while [ $# -gt 0 ]; do
        case "$1" in
        --expect-version)
            [ $# -ge 2 ] || usage_error "--expect-version needs a value"
            expect_version="$2"
            shift 2
            ;;
        --expect-commit)
            [ $# -ge 2 ] || usage_error "--expect-commit needs a value"
            expect_commit="$2"
            shift 2
            ;;
        --repo)
            [ $# -ge 2 ] || usage_error "--repo needs a value"
            repo="$2"
            shift 2
            ;;
        -*)
            usage_error "unknown option for --provenance: $1"
            ;;
        *)
            [ -z "$binary" ] || usage_error "more than one binary given: '$binary' and '$1'"
            binary="$1"
            shift
            ;;
        esac
    done

    [ -n "$binary" ] || usage_error "--provenance needs the path of the binary to check"

    if [ ! -d "$repo" ]; then
        echo "provenance: FAIL — no tree at '$repo'" >&2
        return 1
    fi
    # Absolute, no `..`: the messages below name the tree the binary must match.
    repo="$(cd "$repo" && pwd -P)"

    if [ ! -f "$binary" ]; then
        echo "provenance: FAIL — no binary at '$binary' (nothing was built there)" >&2
        return 1
    fi
    if [ ! -x "$binary" ]; then
        echo "provenance: FAIL — '$binary' is not executable" >&2
        return 1
    fi

    local out="" rc=0
    out="$("$binary" version 2>&1)" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "provenance: FAIL — '$binary version' exited $rc:" >&2
        printf '%s\n' "$out" | sed 's/^/    /' >&2
        return 1
    fi

    local got_version got_commit
    got_version="$(printf '%s\n' "$out" | awk 'NR == 1 && $1 == "zoptimizer" { print $2 }')"
    got_commit="$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*commit:[[:space:]]*//p' | head -n 1)"
    # `-dirty` (if a future build.rs adds it) describes the sources, not which
    # commit they sit on.
    got_commit="${got_commit%%-dirty}"

    if [ -z "$got_version" ] || [ -z "$got_commit" ]; then
        echo "provenance: FAIL — '$binary version' does not look like zoptimizer provenance (want 'zoptimizer <semver>' on line 1 and a 'commit: <sha>' line):" >&2
        printf '%s\n' "$out" | sed 's/^/    /' >&2
        return 1
    fi

    if [ -z "$expect_version" ]; then
        expect_version="$(bash "$script_dir/check_version.sh" "$repo/VERSION")" || {
            echo "provenance: FAIL — cannot read a valid VERSION from '$repo/VERSION'" >&2
            return 1
        }
    fi
    if [ -z "$expect_commit" ]; then
        expect_commit="$(git -C "$repo" rev-parse --short=12 HEAD 2>/dev/null)" || {
            echo "provenance: FAIL — cannot resolve the git HEAD of '$repo'; a binary's commit cannot be proven without a checkout (pass --expect-commit)" >&2
            return 1
        }
    fi

    local failed=0
    if [ "$got_version" != "$expect_version" ]; then
        echo "provenance: FAIL — version mismatch: '$binary' reports '$got_version', '$repo/VERSION' says '$expect_version'" >&2
        echo "            the binary was built before VERSION changed; rebuild it (cargo build --release -p zoptimizer --bin zoptimizer)" >&2
        failed=1
    fi
    if [ "$got_commit" != "$expect_commit" ]; then
        echo "provenance: FAIL — commit mismatch: '$binary' was built at '$got_commit', HEAD of '$repo' is '$expect_commit'" >&2
        echo "            the binary is older than the tree under test; rebuild it (if cargo says 'fresh', the build script's HEAD watch is broken)" >&2
        failed=1
    fi
    if [ "$failed" -ne 0 ]; then
        echo "provenance: FAIL — refusing to gate a binary that did not come from the current tree" >&2
        return 1
    fi

    printf 'provenance: ok — %s reports zoptimizer %s, commit %s (= VERSION and HEAD of %s)\n' \
        "$binary" "$got_version" "$got_commit" "$repo"
}

if [ "${1:-}" = "--provenance" ]; then
    shift
    provenance "$@"
    exit 0
fi

file="${1:-VERSION}"

if [ ! -f "$file" ]; then
    echo "error: $file not found" >&2
    exit 1
fi

version="$(sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$file" | tr -d '\r')"

if [ -z "$version" ]; then
    echo "error: $file is empty" >&2
    exit 1
fi

# Whitespace inside the value means the file is malformed (stray text, two
# versions, a trailing comment). Reject it instead of trimming it into validity.
case "$version" in
*[[:space:]]*)
    echo "error: $file must contain only the version (found whitespace in '$version')" >&2
    exit 1
    ;;
esac

if ! printf '%s' "$version" | grep -Eq \
    '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
then
    echo "error: '$version' is not semver major.minor.patch" >&2
    exit 1
fi

printf '%s\n' "$version"
