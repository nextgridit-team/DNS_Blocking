"""The inventory's entry count is last-known-good evidence, so it must be true.

`feed_inventory.json` exists to answer "what is a subscriber downloading right
now" per feed. `entries` is the number an operator watches for a list that has
silently shrunk, so it has to be the number of records the file serves.

It was not, for the one file that carries a zone preamble. Entry counting was a
hosts-file rule — "every line that is neither blank nor a comment" — and a zone
file is not a hosts file: `rpz/recommended/security.rpz` ships `$TTL`, an `SOA`
and an `NS` line before its records, so its row read 709,476 entries while the
file served 709,473. Three lines of zone scaffolding were being published as
last-known-good records, and no test compared the two numbers.

The format a generated feed declares in its own header (`# Format: Hosts file
...`, `; Format: RPZ ...`) is the thing that decides which lines are records.
These cases pin that decision on synthetic fixtures, then check the committed
inventory against the committed bytes so the published number cannot drift away
from the shipped tree again.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import feed_inventory  # noqa: E402

HOSTS_FIXTURE = """\
# Synthetic Hosts
# Generated: 2026-12-13 01:00:00 UTC
# Format: Hosts file (0.0.0.0 hostname) - exact hostnames preserved
# Original domains (before deduplication): 4

0.0.0.0 one.test
0.0.0.0 two.test

# a comment between records is not a record
0.0.0.0 three.test
"""

RPZ_FIXTURE = """\
; Synthetic RPZ
; Generated: 2026-12-13 01:00:00 UTC
; Format: RPZ (exact hostnames preserved)
; Original domains (before deduplication): 4

; Dropped: 1 name(s) too long to encode in a DNS zone
$TTL 300
@ 300 IN SOA localhost. root.localhost. 1 3600 900 1209600 300
@ 300 IN NS localhost.

one.test CNAME .
two.test CNAME .
three.test CNAME .
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_the_declared_format_is_read_from_the_header(tmp_path):
    hosts = _write(tmp_path, "a.txt", HOSTS_FIXTURE)
    rpz = _write(tmp_path, "a.rpz", RPZ_FIXTURE)
    assert "Hosts" in (feed_inventory.declared_format(hosts) or "")
    assert "RPZ" in (feed_inventory.declared_format(rpz) or "")


def test_a_hosts_file_counts_its_hosts_lines(tmp_path):
    hosts = _write(tmp_path, "a.txt", HOSTS_FIXTURE)
    assert feed_inventory.count_records(hosts) == 3


def test_a_zone_file_does_not_count_its_preamble_as_records(tmp_path):
    """`$TTL`, `SOA` and `NS` are scaffolding: a resolver blocks none of them."""
    rpz = _write(tmp_path, "a.rpz", RPZ_FIXTURE)
    assert feed_inventory.count_records(rpz) == 3
    # The blind rule this replaced counted all six data lines.
    assert feed_inventory.count_data_lines(rpz) == 6


def test_an_unknown_format_keeps_the_data_line_count(tmp_path):
    path = _write(tmp_path, "a.unknown", "one.test\ntwo.test\n# comment\n")
    assert feed_inventory.declared_format(path) is None
    assert feed_inventory.count_records(path) == 2


def test_a_declared_entries_header_still_wins(tmp_path):
    text = HOSTS_FIXTURE.replace(
        "# Original domains", "# Entries: 99\n# Original domains"
    )
    path = _write(tmp_path, "a.txt", text)
    assert feed_inventory.header_entry_count(path) == 99


def test_the_recommended_lists_are_counted_by_format(tmp_path):
    """The two shapes a recommended aggregate actually ships, side by side."""
    hosts = _write(tmp_path, "home_safe.txt", HOSTS_FIXTURE)
    rpz = _write(tmp_path, "security.rpz", RPZ_FIXTURE)
    assert feed_inventory.header_entry_count(hosts) == 3
    assert feed_inventory.header_entry_count(rpz) == 3


@pytest.mark.parametrize("row", json.loads((REPO_ROOT / "feed_inventory.json").read_text())["feeds"])
def test_the_committed_inventory_counts_the_records_the_tree_serves(row):
    """Every row's `entries` must equal the records its own file serves."""
    path = REPO_ROOT / row["path"]
    if not path.exists():
        pytest.skip("row for a feed that is not in the tree; the byte test covers that case")
    if row.get("entries") is None:
        return
    assert row["entries"] == feed_inventory.count_records(path), (
        f"{row['path']} is recorded as {row['entries']} entries but serves "
        f"{feed_inventory.count_records(path)} records; run `python scripts/feed_inventory.py` "
        f"and commit the result"
    )
