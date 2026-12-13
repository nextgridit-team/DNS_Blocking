#!/usr/bin/env python3
"""Fail when the committed blocklist trees stop being refreshed.

The daily Update workflow failed every day from 2026-10-21 to 2026-12-06 with
nothing surfacing it: a failing scheduled run changes no badge, opens no issue
and notifies nobody, so the published trees simply aged. This gate reads the
``Generated:`` header the writers already put in every file and turns "the
pipeline stopped producing" into a failed run that names the age and the file.


The newest header per tree answers "is a publisher alive"; it cannot answer "is
this particular feed still being fetched". A single dead optional source keeps
serving its last good file forever, and the tree still looks fresh because its
siblings move. ``--retained-max-days`` reads ``feed_inventory.json`` for that:
every ``retained`` row carries ``retained_since`` and the reason, so the age is
exact rather than inferred. It is opt-in, because it judges a policy decision
(replace the source, or retire the feed) rather than a broken pipeline.
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple


#: Who writes each published tree. Three scheduled workflows publish here, and
#: every one of them can be disabled, queued forever or failing without changing
#: anything a reader sees — the 46-day silent failure this gate exists for was a
#: stopped *daily* run, and the two hardening jobs can stop just as quietly.
TREE_OWNERS: dict = {
    "services": ".github/workflows/update.yml",
    "security": ".github/workflows/update.yml",
    "rpz": ".github/workflows/update.yml",
    "hardening/lists": ".github/workflows/update_twisted.yml",
    "hardening/active_impersonation": ".github/workflows/update_active_impersonation.yml",
}

#: Trees checked when no ``--path`` is given. The first three are rewritten every
#: day; the two hardening trees run on their own schedules (twisted every other
#: day), so the default limit has to tolerate a skipped run of either.
DEFAULT_PATHS: Tuple[str, ...] = tuple(TREE_OWNERS)

#: ``# Generated: ...``, ``; Generated: ...`` and ``**Generated:** ...`` are all
#: in use. The value is either the generator's UTC stamp or an ISO 8601 stamp.
GENERATED_RE = re.compile(
    r"generated:?\**\s*\**\s*(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?: ?UTC|[+-]\d{2}:?\d{2})?)",
    re.IGNORECASE,
)

#: Headers live at the top of each file; reading the whole tree would mean
#: hundreds of megabytes of domains just to find them.
HEADER_LINES = 20


def parse_generated_timestamp(value: str) -> Optional[datetime]:
    """Parse a ``Generated:`` value into an aware UTC datetime."""
    text = value.strip()
    if text.upper().endswith(" UTC"):
        text = text[:-4] + "+00:00"
    text = text.replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def read_generated_timestamp(path: Path) -> Optional[datetime]:
    """Return the newest parseable ``Generated:`` stamp in one file's header."""
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for _ in range(HEADER_LINES):
                line = handle.readline()
                if not line:
                    break
                match = GENERATED_RE.search(line)
                if match:
                    stamp = parse_generated_timestamp(match.group(1))
                    if stamp is not None:
                        return stamp
    except OSError:
        return None
    return None


def newest_generated(root: Path) -> Tuple[Optional[datetime], Optional[Path]]:
    """Return the newest ``Generated:`` stamp and the file that carries it."""
    newest: Optional[datetime] = None
    newest_path: Optional[Path] = None
    if root.is_file():
        candidates: Iterable[Path] = [root]
    else:
        candidates = sorted(root.rglob("*"))
    for path in candidates:
        if not path.is_file():
            continue
        stamp = read_generated_timestamp(path)
        if stamp is not None and (newest is None or stamp > newest):
            newest, newest_path = stamp, path
    return newest, newest_path


def check_paths(
    paths: Sequence[str],
    max_age_days: float,
    now: Optional[datetime] = None,
) -> Tuple[bool, List[str]]:
    """Return (fresh, messages) for the given trees.

    A missing tree, a tree with no ``Generated:`` header, or a newest header
    older than ``max_age_days`` is a failure: each one means the publisher that
    owns that tree has stopped writing.
    """
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    limit = max_age_days * 86400
    messages: List[str] = []
    fresh = True

    for raw in paths:
        root = Path(raw)
        owner = TREE_OWNERS.get(str(raw))
        owner_note = f" (written by {owner})" if owner else ""
        if not root.exists():
            messages.append(f"{root}: path does not exist{owner_note}")
            fresh = False
            continue

        newest, newest_path = newest_generated(root)
        if newest is None:
            messages.append(f"{root}: no 'Generated:' header found")
            fresh = False
            continue

        age_seconds = (reference - newest).total_seconds()
        age_days = age_seconds / 86400
        if age_seconds > limit:
            messages.append(
                f"{newest_path}: newest 'Generated:' header is {age_days:.1f} days old "
                f"({newest.isoformat()}), older than the {max_age_days:g}-day limit{owner_note}"
            )
            fresh = False
        else:
            messages.append(
                f"{newest_path}: newest 'Generated:' header is {age_days:.1f} days old "
                f"({newest.isoformat()}) — within the {max_age_days:g}-day limit"
            )

    return fresh, messages


#: The committed per-feed inventory. The publisher writes it with the same build
#: as the feeds, so ``retained_since`` is the age the subscriber is actually served.
INVENTORY_PATH = "feed_inventory.json"

#: Row status the publisher uses for a feed whose upstream failed and whose last
#: good bytes are still being served.
RETAINED_STATUS = "retained"


def retained_rows(
    inventory: Path, max_days: float, now: datetime
) -> Tuple[bool, List[str]]:
    """Return (ok, messages) for feeds retained longer than ``max_days``.

    Fail-closed: when this check is requested, an inventory that cannot be read
    means the age of every feed is unknown, and unknown is not fine.
    """
    if not inventory.exists():
        return False, [
            f"{inventory}: per-feed inventory is missing, so retained feeds cannot be judged"
        ]
    try:
        data = json.loads(inventory.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return False, [f"{inventory}: cannot read the per-feed inventory ({error})"]
    rows = data.get("feeds") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return False, [f"{inventory}: the per-feed inventory has no 'feeds' list"]

    over: List[str] = []
    undated: List[str] = []
    retained = 0
    limit = max_days * 86400
    for row in rows:
        if not isinstance(row, dict) or row.get("status") != RETAINED_STATUS:
            continue
        retained += 1
        since = parse_generated_timestamp(str(row.get("retained_since") or ""))
        if since is None:
            undated.append(str(row.get("path")))
            continue
        age_seconds = (now - since).total_seconds()
        if age_seconds <= limit:
            continue
        reason = row.get("retained_reason") or "no reason recorded"
        urls = row.get("source_urls") or []
        source = f"; source {urls[0]}" if urls else ""
        over.append(
            f"{row.get('path')}: retained for {max(0.0, age_seconds) / 86400:.1f} days "
            f"(since {row.get('retained_since')}) — {reason}{source}"
        )

    messages = list(over)
    if undated:
        messages.append(
            "retained feeds with no usable retained_since, age unknown: "
            + ", ".join(sorted(undated))
        )
    if not retained:
        messages.append(
            f"{inventory}: no feed is retained — every published row was rewritten"
        )
    elif not over:
        messages.append(
            f"{inventory}: {retained} retained feed(s), none older than the "
            f"{max_days:g}-day retention limit"
        )
    return not over, messages


def render_summary(
    fresh: bool,
    messages: Sequence[str],
    max_age_days: float,
    retention: Optional[Tuple[bool, Sequence[str]]] = None,
    retained_max_days: Optional[float] = None,
) -> str:
    """Render the gate result as markdown for a CI job summary."""
    lines = ["## Output freshness", ""]
    for message in messages:
        lines.append(f"- {'OK' if fresh else 'STALE'}: {message}")
    lines.append("")
    if fresh:
        lines.append(f"Newest published output is within the {max_age_days:g}-day limit.")
    else:
        lines.append(
            f"**FAILED:** published outputs are older than the {max_age_days:g}-day limit. "
            "The publisher has stopped writing usable output."
        )
    if retention is not None:
        retention_ok, retention_messages = retention
        lines.extend(["", "## Retained feeds", ""])
        for message in retention_messages:
            lines.append(f"- {'OK' if retention_ok else 'STALE'}: {message}")
        lines.append("")
        if retention_ok:
            lines.append(
                "No feed is serving bytes older than the "
                f"{retained_max_days:g}-day retention limit."
            )
        else:
            lines.append(
                f"**FAILED:** a feed has been serving the same bytes for longer than the "
                f"{retained_max_days:g}-day retention limit. Its upstream has been failing "
                "for that long. This is a source decision — replace the source or retire "
                "the feed — not a broken publisher."
            )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--path",
        dest="paths",
        action="append",
        help="tree (or single file) to check; may be repeated",
    )
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=3.0,
        help="oldest acceptable newest 'Generated:' header, in days (default: 3)",
    )
    parser.add_argument(
        "--retained-max-days",
        type=float,
        default=None,
        help=(
            "also fail when a feed in feed_inventory.json has been serving its last good "
            "bytes for longer than this many days (opt-in: judges a source decision)"
        ),
    )
    parser.add_argument(
        "--inventory",
        help=f"per-feed inventory to read with --retained-max-days (default: {INVENTORY_PATH})",
    )
    parser.add_argument(
        "--now",
        help="reference time for the age calculation (ISO 8601), for tests",
    )
    parser.add_argument(
        "--output",
        help="append the markdown result here (e.g. $GITHUB_STEP_SUMMARY)",
    )
    args = parser.parse_args(argv)

    now = None
    if args.now:
        now = parse_generated_timestamp(args.now)
        if now is None:
            print(f"Invalid --now value: {args.now}", file=sys.stderr)
            return 2

    tree_ok, messages = check_paths(args.paths or list(DEFAULT_PATHS), args.max_age_days, now)
    retention = None
    if args.retained_max_days is not None:
        inventory = Path(args.inventory or INVENTORY_PATH)
        reference = now or datetime.now(timezone.utc)
        retention = retained_rows(inventory, args.retained_max_days, reference)
        # Label with this check's own result: a fresh tree does not make an
        # over-limit feed fresh, and an over-limit feed does not make the tree
        # stale. Printing one global verdict against both lines said both.
        for message in retention[1]:
            print(("OK: " if retention[0] else "STALE: ") + message)
    fresh = tree_ok and (retention is None or retention[0])
    for message in messages:
        print(("OK: " if tree_ok else "STALE: ") + message)
    if args.output:
        with open(args.output, "a", encoding="utf-8") as handle:
            handle.write(
                render_summary(
                    tree_ok,
                    messages,
                    args.max_age_days,
                    retention=retention,
                    retained_max_days=args.retained_max_days,
                )
                + "\n"
            )
    if not fresh:
        print(
            f"Freshness gate failed: published outputs are older than {args.max_age_days:g} day(s)"
            + (
                f", or a feed has outlived the {args.retained_max_days:g}-day retention limit"
                if args.retained_max_days is not None
                else ""
            )
            + ".",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
