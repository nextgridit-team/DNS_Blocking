#!/usr/bin/env bash
set -euo pipefail

# Optional feeds may be down without failing the build. The generator records
# which ones, and the validator skips the "file must exist" check for them so a
# stale-but-good list survives until the feed returns.
DNSB_UNAVAILABLE_SOURCES="$(mktemp -t dnsb-unavailable-XXXXXX.json)"
export DNSB_UNAVAILABLE_SOURCES
# Where each service's bytes came from this run. The generator records it, the
# validator folds it into the quality reports, and the inventory publishes it so
# a subscriber can tell which upstream a stale feed follows.
DNSB_SERVICE_SOURCES="$(mktemp -t dnsb-sources-XXXXXX.json)"
export DNSB_SERVICE_SOURCES
trap 'rm -f "$DNSB_UNAVAILABLE_SOURCES" "$DNSB_SERVICE_SOURCES"' EXIT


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

# Last of all: the per-feed inventory reads both the quality reports and the
# files they describe, so a feed that kept stale bytes is visible next to a feed
# that refreshed. It carries the previous inventory forward, which is how a
# retained feed keeps its real retrieval date instead of the run's date.
echo "Refreshing feed inventory"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  python3 scripts/feed_inventory.py --summary-output "$GITHUB_STEP_SUMMARY"
else
  python3 scripts/feed_inventory.py
fi
