"""Last-known-good evidence must describe the bytes that actually shipped.

A `retained` row is how a subscriber learns that a feed stopped answering: the
publisher keeps the last good file, the inventory keeps the row, and
`retained_since` names the moment the data froze. That is a claim about the file
on disk, so it is checkable offline: the frozen file's own `Generated:` header
has to be the same instant the row reports. When they drift - a file rewritten
while the row still reads `retained`, or a `retained_since` bumped without new
bytes - the evidence points at data the subscriber is not being served.

The same question decides what an empty `source_urls` on a *service* row means.
After the provenance gate, a fetched service that cannot name an upstream cannot
publish, so the only service files allowed to ship without a `Source:` line are
the ones this repo curates itself. `FEED_STATUS.md` has to say exactly that: an
earlier draft of its table still offered "the file was written before the
`Source:` header existed" as a live explanation, a state the publisher can no
longer produce.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402

INVENTORY = REPO_ROOT / "feed_inventory.json"
GENERATED_LINE = re.compile(r"^(?:#|;)\s*Generated:\s*(?P<stamp>.+?)\s*$", re.MULTILINE)


def inventory_rows() -> list:
    payload = json.loads(INVENTORY.read_text(encoding="utf-8"))
    return payload["feeds"] if isinstance(payload, dict) else payload


def generated_stamp(path: Path) -> str:
    match = GENERATED_LINE.search(path.read_text(encoding="utf-8", errors="replace"))
    assert match, f"{path} carries no Generated: header"
    return match.group("stamp")


def test_every_retained_row_names_the_instant_its_file_froze():
    retained = [row for row in inventory_rows() if row.get("status") == "retained"]
    assert retained, "the retained set is empty - either the feeds recovered or the rows vanished"

    for row in retained:
        path = REPO_ROOT / row["path"]
        assert path.exists(), f"{row['path']} is recorded as retained but is not on disk"
        assert generated_stamp(path) == row["retained_since"], (
            f"{row['path']} says it froze at {row['retained_since']} but its own header "
            f"reads {generated_stamp(path)}"
        )


def test_a_retained_row_keeps_the_upstream_that_failed():
    """The last good bytes still need a locator: it is the URL worth re-checking."""
    for row in inventory_rows():
        if row.get("status") != "retained":
            continue
        assert row.get("source_urls"), f"{row['path']} is retained with no upstream recorded"
        assert row.get("retained_reason"), f"{row['path']} is retained with no recorded reason"


def test_no_published_service_file_ships_without_a_source_unless_curated():
    """The gate's exemption is the only way an unattributed service can exist."""
    curated = generator.curated_service_ids()

    for row in inventory_rows():
        if row.get("status") != "published":
            continue
        path = row["path"]
        if "/lists/" not in path:
            continue  # aggregates are empty by construction, asserted elsewhere
        if row.get("source_urls"):
            continue
        service_id = Path(path).stem
        assert service_id in curated, (
            f"{path} is published with no upstream and is not a curated service - the "
            f"provenance gate should have refused it"
        )


def test_the_doc_does_not_offer_a_state_the_publisher_cannot_produce():
    text = (REPO_ROOT / "FEED_STATUS.md").read_text(encoding="utf-8")

    assert "written before the `Source:` header existed" not in text
    # The two states that can actually ship:
    assert "curated" in text.split("| a service file", 1)[1].split("\n", 1)[0]
    assert "retained" in text
