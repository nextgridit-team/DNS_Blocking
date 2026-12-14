"""The inventory paragraph must name fields the artifacts it points at actually have.

`README.md` tells a subscriber whose feed stopped advancing to read two committed
artifacts: each layer's `quality_report.json` (`unavailable_sources`, one entry per
dead upstream with `service`, `url`, `reason`) and `feed_inventory.json` (the rows
and the top-level `summary`). The page therefore attributes field names to files
committed beside it, and a name it invents, or one it renames, sends the reader
after a key that is not there.

The `summary` block is the case that went wrong: the page listed four of its
twelve keys — `published`, `retained`, `missing`, `all_fresh` — and dropped the
two the same paragraph is about, `stale` and `stale_paths`. `stale_paths` *is* the
answer to "which files are frozen"; without it the page made the reader grade rows
by hand against a field it did name. See #158.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"
INVENTORY = REPO_ROOT / "feed_inventory.json"

#: Backticked tokens in these paragraphs that are not field names: the branch, and
#: the values a `status` or `freshness` field can hold. Anything else in backticks
#: in these paragraphs is read as a claim about one of the artifacts.
NOT_A_FIELD = {
    "main",
    "fresh",
    "stale",
    "published",
    "retained",
    "missing",
    "unreported",
    "retired",
}


def inventory_paragraphs() -> list:
    """The README paragraphs that discuss `feed_inventory.json`."""
    text = README.read_text(encoding="utf-8")
    paragraphs = [p for p in re.split(r"\n\s*\n", text) if "feed_inventory.json" in p]
    assert paragraphs, "README no longer points at feed_inventory.json"
    return paragraphs


def inventory_field_names() -> set:
    """Every lower-snake backticked token the inventory paragraphs name."""
    names = set()
    for paragraph in inventory_paragraphs():
        names.update(re.findall(r"`([a-z][a-z0-9_]*)`", paragraph))
    return names - NOT_A_FIELD


def committed_inventory() -> dict:
    return json.loads(INVENTORY.read_text(encoding="utf-8"))


def available_fields() -> set:
    """Every field name the two artifacts the paragraph points at actually carry."""
    payload = committed_inventory()
    available = set(payload) | set(payload["summary"])
    for row in payload["feeds"]:
        available |= set(row)

    reports = sorted(REPO_ROOT.glob("*/quality_report.json"))
    assert reports, "no layer quality_report.json found"
    for path in reports:
        report = json.loads(path.read_text(encoding="utf-8"))
        available |= set(report)
        for entry in report.get("unavailable_sources") or []:
            available |= set(entry)
    return available


def test_every_field_the_page_names_exists_in_the_artifacts_it_points_at():
    invented = sorted(inventory_field_names() - available_fields())
    assert not invented, (
        "README names field(s) the committed artifacts do not carry: "
        f"{invented}; available: {sorted(available_fields())}"
    )


def test_the_page_points_at_the_field_that_lists_the_frozen_files():
    """The page must name `stale_paths`, and that field must mean what it says."""
    payload = committed_inventory()
    summary = payload["summary"]
    rows = payload["feeds"]

    assert "stale_paths" in inventory_field_names(), (
        "README no longer points a reader at `summary.stale_paths`, the field that "
        "lists every frozen file; it made the reader grade rows by hand instead"
    )

    derived = sorted({str(row["path"]) for row in rows if row.get("freshness") == "stale"})
    assert sorted(summary["stale_paths"]) == derived, (
        "`summary.stale_paths` in the committed inventory does not equal the rows whose "
        f"freshness is stale: {summary['stale_paths']} vs {derived}"
    )
    assert summary["stale"] == len(derived), (
        f"`summary.stale` is {summary['stale']} but {len(derived)} row(s) are stale"
    )


def test_the_page_does_not_shrink_the_summary_block_back_to_four_counts():
    """The specific regression: an exhaustive-looking list of four keys must not return."""
    text = " ".join(inventory_paragraphs())
    assert "(`published`, `retained`, `missing`, `all_fresh`)" not in text, (
        "README again presents the summary block as those four keys; the block also "
        "carries `stale`/`stale_paths`, which is what the paragraph is asking about"
    )
