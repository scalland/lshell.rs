#!/usr/bin/env bash
# D2: Pin the upstream lshell reference clone (orig/lshell) to the stable tag
# 0.11.1, commit eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf.
#
# Per decisions.md D-T1: the port target is the pinned stable tag, not master.
# The script fetches the tag into the existing shallow clone and fails loudly
# (non-zero exit) if the tag cannot be fetched, checked out, or if the resolved
# commit does not match the pinned hash.
set -euo pipefail

TAG="0.11.1"
EXPECTED_COMMIT="eb1b1362cf4fa75623b054e9a0a9f01b6c9dbbcf"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
UPSTREAM_DIR="$REPO_ROOT/orig/lshell"

if [ ! -d "$UPSTREAM_DIR/.git" ]; then
    echo "error: upstream clone not found at $UPSTREAM_DIR (expected a shallow clone of https://github.com/ghantoos/lshell)" >&2
    exit 1
fi

cd "$UPSTREAM_DIR"

if ! git fetch --depth 1 origin tag "$TAG"; then
    echo "error: unable to fetch tag $TAG from origin; cannot pin the porting source" >&2
    exit 1
fi

if ! git checkout --quiet "$TAG"; then
    echo "error: unable to check out tag $TAG" >&2
    exit 1
fi

ACTUAL_COMMIT="$(git rev-parse HEAD)"
if [ "$ACTUAL_COMMIT" != "$EXPECTED_COMMIT" ]; then
    echo "error: tag $TAG resolved to $ACTUAL_COMMIT, expected $EXPECTED_COMMIT; refusing to pin a mismatched source" >&2
    exit 1
fi

echo "pinned orig/lshell at tag $TAG ($ACTUAL_COMMIT)"