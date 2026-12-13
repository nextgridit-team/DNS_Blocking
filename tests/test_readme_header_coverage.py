"""Every header line a subscriber downloads must be explained on the page.

The publisher stamps a comment block at the top of every file it writes, and the
subscriber reads that block first: the build stamp, the format, and — since
provenance moved into the bytes — the upstream the names came from. A line nobody
explains is a line the reader has to guess at, worst where it matters most:
`Source:` is a URL they must not share blindly, `Dropped:` says the file is short
of the count printed above it.

The vocabulary is *derived from the shipped tree*, not from a list someone
remembers to update, so a header line added to the generator fails here until the
product page explains it.

Scope: files the publisher stamped with `Generated:`. `PUBLISHING_POLICY.md` names
five generated roots, and only four of them are written by our build — `tunneling/`
holds prepared third-party lists that keep their upstream's own `Type:` /
`Updated …:` header and that our generator never rewrites. Scoping by the stamp
rather than by a folder list means a *new* publisher-written tree is covered the
day it appears, while harvested data is left to the README that documents it.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"
INVENTORY = REPO_ROOT / "feed_inventory.json"

sys.path.insert(0, str(REPO_ROOT / "tests"))
from test_repo_size_policy import GENERATED_ROOTS  # noqa: E402  (the policy's own root list)

HEADER_SCAN_LINES = 12
STAMP_SCAN_LINES = 4
KEY_LINE = re.compile(r"^(?:#|;)\s*(?P<key>[A-Za-z][^:]{0,48}):")

#: `README.md` must name each header key exactly as it appears in the files.
DOCUMENTED = {
    "Generated",
    "Format",
    "Source",
    "Category",
    "Included categories",
    "Original domains (before deduplication)",
    "Dropped",
    "Purpose",
    "Seed domains",
    "Entries",
}


def published_files() -> list:
    """Files our publisher wrote: those it stamped with a `Generated:` line."""
    found = []
    for root in GENERATED_ROOTS:
        for pattern in ("**/*.txt", "**/*.rpz"):
            for path in (REPO_ROOT / root).glob(pattern):
                if not path.is_file():
                    continue
                head = path.read_text(encoding="utf-8", errors="replace").splitlines()[:STAMP_SCAN_LINES]
                if any("Generated:" in line for line in head):
                    found.append(path)
    return sorted(found)


def header_keys() -> set:
    keys = set()
    for path in published_files():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:HEADER_SCAN_LINES]:
            match = KEY_LINE.match(line)
            if match:
                keys.add(match.group("key").strip())
    return keys


def test_the_scan_covers_every_feed_the_publisher_inventories():
    """A published feed the scan cannot see is a header nobody checks."""
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    rows = inventory["feeds"] if isinstance(inventory, dict) else inventory
    inventoried = {row["path"] for row in rows}

    scanned = {path.relative_to(REPO_ROOT).as_posix() for path in published_files()}
    unscanned = sorted(inventoried - scanned)

    assert not unscanned, (
        f"{len(unscanned)} inventoried feed(s) carry no `Generated:` stamp and so are outside this "
        f"check, e.g. {unscanned[:5]}"
    )


def test_the_tree_publishes_only_header_lines_this_test_knows_about():
    observed = header_keys()

    unexpected = observed - DOCUMENTED
    assert not unexpected, (
        f"the publisher emits header line(s) no reader is told about: {sorted(unexpected)} - "
        f"document them in README.md and add them to DOCUMENTED"
    )


def test_every_published_header_line_is_explained_on_the_product_page():
    text = README.read_text(encoding="utf-8")

    missing = sorted(key for key in header_keys() if f"`{key}:" not in text)
    assert not missing, f"README.md never explains header line(s): {missing}"


def fenced_blocks(text: str) -> list:
    return re.findall(r"```[a-z]*\n(.*?)```", text, re.S)


def header_block(text: str, must_contain: str) -> str:
    for block in fenced_blocks(text):
        if must_contain in block:
            return block
    raise AssertionError(f"README.md has no header example containing {must_contain!r}")


def test_the_page_shows_a_service_header_not_only_a_bundle_header():
    """A bundle's header cannot teach a reader what `Source:` means."""
    text = README.read_text(encoding="utf-8")

    assert "`Source:`" in text
    assert "`Category:`" in text
    example = header_block(text, "# Source:")
    # The example must be synthetic, not a copy of a file that moves every build.
    assert "example.invalid" in example
    assert "nextgridit-team/DNS_Blocking" not in example


def test_the_page_shows_an_opt_in_hardening_header():
    """The hardening layer's header is the one a cautious reader meets first."""
    text = README.read_text(encoding="utf-8")

    for key in ("`Purpose:`", "`Seed domains:`", "`Entries:`"):
        assert key in text, f"README.md never explains {key}, which the hardening lists ship"
    example = header_block(text, "# Seed domains:")
    assert "exact hostnames preserved" in example
    assert ".example" in example  # RFC 2606 reserved, so nothing here can rot


def test_the_page_says_the_generated_stamp_is_ours_not_the_upstream_s():
    """The one claim that stops a reader treating `Generated:` as upstream health."""
    text = README.read_text(encoding="utf-8")

    assert "our clock, not the upstream's" in text
