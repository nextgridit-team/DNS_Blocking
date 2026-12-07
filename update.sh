#!/usr/bin/env bash
set -euo pipefail

# Optional feeds may be down without failing the build. The generator records
# which ones, and the validator skips the "file must exist" check for them so a
# stale-but-good list survives until the feed returns.
DNSB_UNAVAILABLE_SOURCES="$(mktemp -t dnsb-unavailable-XXXXXX.json)"
export DNSB_UNAVAILABLE_SOURCES
trap 'rm -f "$DNSB_UNAVAILABLE_SOURCES"' EXIT


echo "Run Generator"
python3 scripts/generator.py
echo "Running Quality Validation"
python3 scripts/validate_lists.py
echo "Running Tunneling Script"
python3 scripts/tunneling.py

# Last, because it reads the quality reports the validator just wrote: the
# machine-readable docs are derived, never hand-edited, so they cannot describe
# a tree that no longer exists.
echo "Refreshing machine-readable docs"
python3 scripts/generate_repo_docs.py
