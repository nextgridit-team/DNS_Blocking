#!/usr/bin/env bash
set -euo pipefail

# Optional feeds may be down without failing the build. The generator records
# which ones, and the validator skips the "file must exist" check for them so a
# stale-but-good list survives until the feed returns.
DNSB_UNAVAILABLE_SOURCES="$(mktemp -t dnsb-unavailable-XXXXXX.json)"
export DNSB_UNAVAILABLE_SOURCES
trap 'rm -f "$DNSB_UNAVAILABLE_SOURCES"' EXIT


#echo "Building services.json"
#python scripts/build_services.py

#echo "Running Services Script"
#python scripts/service_list_generator.py


#echo "Custom Cats"
#./scripts/build_categories.sh

echo "Run Generator"
python3 scripts/generator.py
echo "Running Quality Validation"
python3 scripts/validate_lists.py
echo "Running Tunneling Script"
python3 scripts/tunneling.py
