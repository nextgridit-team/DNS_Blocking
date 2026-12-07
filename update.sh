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
echo "Regenerating Machine-Readable Docs"
python3 scripts/generate_docs.py
echo "Running Tunneling Script"
python3 scripts/tunneling.py
