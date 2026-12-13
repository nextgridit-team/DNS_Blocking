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

It reads the working tree by default, which is the wrong tree to read when the
checkout is behind: with ``--ref origin/main`` the same question is answered from
the published revision, and a behind checkout warns instead of quietly looking
like a dead publisher.
"""

import argparse
import json
import re
import subprocess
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


def _git(arguments: Sequence[str], cwd: Optional[Path]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *arguments],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
    )


def generated_in_ref(
    ref: str, path: str, cwd: Optional[Path] = None
) -> Tuple[bool, Optional[datetime], Optional[str]]:
    """Return ``(present, newest stamp, file)`` for one tree inside ``ref``.

    The gate used to answer only "how old is what I have checked out", which is a
    different question from "how old is what was published" (issue #71). Reading
    the headers out of the revision answers the second one in a fraction of a
    second, because git decompresses the blobs but only the matching header lines
    come back.

    ``path`` is judged on its own: a revision-wide maximum would let one fresh
    tree hide a stopped publisher on another, which is exactly the failure this
    gate exists to catch.
    """
    listing = _git(["ls-tree", "-r", "--name-only", ref, "--", path], cwd)
    if listing.returncode != 0:
        message = listing.stderr.strip().splitlines()
        raise RuntimeError(message[-1] if message else f"git ls-tree exited {listing.returncode}")
    if not listing.stdout.strip():
        return False, None, None

    result = _git(["grep", "-m", "1", "-i", "-I", "-e", "generated:", ref, "--", path], cwd)
    # git grep exits 1 when nothing matched; anything else is a real error.
    if result.returncode not in (0, 1):
        message = result.stderr.strip().splitlines()
        raise RuntimeError(message[-1] if message else f"git grep exited {result.returncode}")

    newest: Optional[datetime] = None
    newest_path: Optional[str] = None
    prefix = f"{ref}:"
    for line in result.stdout.splitlines():
        if not line.startswith(prefix):
            continue
        rest = line[len(prefix) :]
        found, _, text = rest.partition(":")
        match = GENERATED_RE.search(text)
        if not match:
            continue
        stamp = parse_generated_timestamp(match.group(1))
        if stamp is not None and (newest is None or stamp > newest):
            newest, newest_path = stamp, found
    return True, newest, newest_path


def published_branch(cwd: Optional[Path] = None) -> Optional[str]:
    """Name the branch whose tree is the published one, as git sees it.

    Deliberately not ``@{u}``: a feature branch tracks *itself* on the remote and
    can be simultaneously up to date with that and four commits behind the
    published tree, which is the exact trap this warning exists to name.
    """
    head = _git(["rev-parse", "--abbrev-ref", "origin/HEAD"], cwd)
    name = head.stdout.strip() if head.returncode == 0 else ""
    candidates = [candidate for candidate in (name,) if candidate]
    candidates += ["origin/main", "main"]
    for candidate in candidates:
        exists = _git(["rev-parse", "--verify", "--quiet", f"{candidate}^{{commit}}"], cwd)
        if exists.returncode == 0:
            return candidate
    upstream = _git(["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], cwd)
    return upstream.stdout.strip() or None


def checkout_behind(cwd: Optional[Path] = None) -> Optional[str]:
    """Say how far the working tree trails the published branch, when it does.

    A stale checkout and a stopped publisher produce the same age, and the gate
    can only read one of them from the working tree. Naming the difference is
    the whole point of the warning: it never turns a behind checkout into a pass.
    """
    name = published_branch(cwd)
    if not name:
        return None
    behind = _git(["rev-list", "--count", f"HEAD..{name}"], cwd)
    if behind.returncode != 0:
        return None
    try:
        count = int(behind.stdout.strip() or "0")
    except ValueError:
        return None
    if count <= 0:
        return None
    commits = "commit" if count == 1 else "commits"
    return (
        f"this checkout is {count} {commits} behind {name}; the gate reads the working "
        f"tree, so a stale result here can be a stale checkout rather than a stopped "
        f"publisher — re-run with --ref {name} to check what is published"
    )


def check_paths(
    paths: Sequence[str],
    max_age_days: float,
    now: Optional[datetime] = None,
    ref: Optional[str] = None,
    cwd: Optional[Path] = None,
) -> Tuple[bool, List[str]]:
    """Return (fresh, messages) for the given trees.

    A missing tree, a tree with no ``Generated:`` header, or a newest header
    older than ``max_age_days`` is a failure: each one means the publisher that
    owns that tree has stopped writing. With ``ref`` the headers are read out of
    that git revision instead of the working tree.
    """
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    limit = max_age_days * 86400
    messages: List[str] = []
    fresh = True

    if ref is not None:
        for raw in paths:
            try:
                present, newest, newest_path = generated_in_ref(ref, raw, cwd)
            except RuntimeError as error:
                return False, [f"{ref}: cannot read headers from the revision ({error})"]
            if not present:
                messages.append(f"{ref}:{raw}: path does not exist")
                fresh = False
                continue
            if newest is None:
                messages.append(f"{ref}:{raw}: no 'Generated:' header found")
                fresh = False
                continue
            # A stamp ahead of the reference clock is a clock-skew artefact, not a
            # negative age; report it as zero rather than printing "-2.6 days old".
            age_seconds = (reference - newest).total_seconds()
            age_days = max(0.0, age_seconds / 86400)
            where = f"{ref}:{newest_path}"
            if age_seconds > limit:
                messages.append(
                    f"{where}: newest 'Generated:' header is {age_days:.1f} days old "
                    f"({newest.isoformat()}), older than the {max_age_days:g}-day limit"
                )
                fresh = False
            else:
                messages.append(
                    f"{where}: newest 'Generated:' header is {age_days:.1f} days old "
                    f"({newest.isoformat()}) — within the {max_age_days:g}-day limit"
                )
        return fresh, messages

    for raw in paths:
        root = Path(raw) if cwd is None else Path(cwd) / raw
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
        age_days = max(0.0, age_seconds / 86400)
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

#: Sources that have permanently stopped serving, recorded with the provider and
#: the issue tracking them. A retention alarm that is red every day for a feed
#: whose endpoint returns 410 Gone trains its reader to ignore it, which is the
#: failure this whole gate exists to prevent — so a documented retirement is
#: reported as retired, and anything else still fails.
KNOWN_RETIRED_PATH = "scripts/known_retired_sources.json"


def reason_agrees(entry: dict, retained_reason: str) -> bool:
    """Does the recorded failure still match the reason the entry retired it for?

    The register says *why* a source is gone (``410 Client Error: Gone``). A feed
    that now reports something else — a timeout, a 503 — is a new failure that
    happens to share a URL, so it must not inherit the exemption.
    """
    expected = str(entry.get("reason") or "").strip().lower()
    return bool(expected) and expected in str(retained_reason).lower()


def load_known_retired(path: Path) -> Tuple[dict, Optional[str]]:
    """Return ({url: entry}, error) for the documented retired sources.

    Fail-closed on a register that exists but cannot be read: a malformed
    exemption list must not silently exempt anything, and must not silently fail
    either — the operator asked for it, so they get told it is broken.
    """
    if not path.exists():
        return {}, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return {}, f"{path}: cannot read the known-retired register ({error})"
    sources = data.get("sources") if isinstance(data, dict) else None
    if not isinstance(sources, list):
        return {}, f"{path}: the known-retired register has no 'sources' list"
    register = {}
    for entry in sources:
        if not isinstance(entry, dict) or not entry.get("url"):
            return {}, f"{path}: every 'sources' entry needs a 'url'"
        missing = [field for field in ("provider", "reason", "tracked") if not entry.get(field)]
        if missing:
            # An entry without a reason cannot tell a retirement from a new
            # failure, which is the whole guard; without `tracked` nobody owns it.
            return {}, (
                f"{path}: entry {entry['url']} is missing {', '.join(missing)}"
            )
        register[str(entry["url"])] = entry
    return register, None


def retained_rows(
    inventory: Path,
    max_days: float,
    now: datetime,
    known_retired: Optional[dict] = None,
) -> Tuple[bool, List[str]]:
    """Return (ok, messages) for feeds retained longer than ``max_days``.

    Fail-closed: when this check is requested, an inventory that cannot be read
    means the age of every feed is unknown, and unknown is not fine.

    ``known_retired`` maps a source URL to a register entry (provider, reason,
    tracked issue). A feed whose recorded source is registered as permanently
    gone is reported as retired and does not fail the gate; a feed retained past
    the limit for any other reason still does.
    """
    register = dict(known_retired or {})
    matched = set()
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
    retired: List[str] = []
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
        urls = [str(url) for url in (row.get("source_urls") or [])]
        # A registered URL is not enough: the entry records *why* the source is
        # gone, and a feed that now fails for a different reason is a new event
        # that inherits nothing. Two things have to agree — the URL and the
        # reason the inventory recorded for the failure.
        registered = [url for url in urls if url in register and reason_agrees(register[url], reason)]
        mismatched = [url for url in urls if url in register and url not in registered]
        if mismatched:
            entry = register[mismatched[0]]
            over.append(
                f"{row.get('path')}: retained for {max(0.0, age_seconds) / 86400:.1f} days "
                f"(since {row.get('retained_since')}) — {reason}; source {mismatched[0]} is "
                f"registered as retired for '{entry.get('reason')}' "
                f"({entry.get('tracked') or 'no issue recorded'}), which no longer "
                "describes this failure — re-check the register"
            )
            continue
        if registered:
            matched.update(registered)
            entry = register[registered[0]]
            retired.append(
                f"{row.get('path')}: retired — retained for "
                f"{max(0.0, age_seconds) / 86400:.1f} days (since {row.get('retained_since')}) "
                f"because {entry.get('provider') or 'the provider'} no longer serves "
                f"{registered[0]} ({entry.get('reason') or reason}); "
                f"tracked in {entry.get('tracked') or 'no issue recorded'}"
            )
            continue
        source = f"; source {urls[0]}" if urls else ""
        over.append(
            f"{row.get('path')}: retained for {max(0.0, age_seconds) / 86400:.1f} days "
            f"(since {row.get('retained_since')}) — {reason}{source}"
        )

    messages = list(retired) + list(over)
    if undated:
        messages.append(
            "retained feeds with no usable retained_since, age unknown: "
            + ", ".join(sorted(undated))
        )
    stale_entries = sorted(set(register) - matched)
    for url in stale_entries:
        entry = register[url]
        messages.append(
            f"warning: known-retired entry matches no retained feed ({url}; "
            f"tracked in {entry.get('tracked') or 'no issue recorded'}) — "
            "the register can be shortened"
        )
    if not retained:
        messages.append(
            f"{inventory}: no feed is retained — every published row was rewritten"
        )
    elif not over:
        detail = (
            f", {len(retired)} of them past the limit but registered as retired"
            if retired
            else f", none older than the {max_days:g}-day retention limit"
        )
        messages.append(f"{inventory}: {retained} retained feed(s){detail}")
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
        if message.startswith("warning:"):
            lines.append(f"- {message}")
        else:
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
        "--known-retired",
        help=(
            "register of sources documented as permanently gone; a feed retained past "
            "the limit whose recorded source is registered reports as retired instead "
            f"of failing (default: {KNOWN_RETIRED_PATH})"
        ),
    )
    parser.add_argument(
        "--ref",
        help=(
            "read the 'Generated:' headers from this git revision instead of the "
            "working tree (e.g. --ref origin/main); answers what is published, not "
            "what happens to be checked out"
        ),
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

    paths = args.paths or list(DEFAULT_PATHS)
    tree_ok, messages = check_paths(paths, args.max_age_days, now, ref=args.ref)
    retention = None
    if args.retained_max_days is not None:
        inventory = Path(args.inventory or INVENTORY_PATH)
        reference = now or datetime.now(timezone.utc)
        register, register_error = load_known_retired(
            Path(args.known_retired or KNOWN_RETIRED_PATH)
        )
        if register_error:
            print(f"STALE: {register_error}", file=sys.stderr)
            return 2
        retention = retained_rows(
            inventory, args.retained_max_days, reference, known_retired=register
        )
        # Label with this check's own result: a fresh tree does not make an
        # over-limit feed fresh, and an over-limit feed does not make the tree
        # stale. Printing one global verdict against both lines said both.
        for message in retention[1]:
            print(("OK: " if retention[0] else "STALE: ") + message)
    behind = None if args.ref else checkout_behind()
    if behind:
        messages = [f"warning: {behind}", *messages]
    fresh = tree_ok and (retention is None or retention[0])
    for message in messages:
        print(message if message.startswith("warning:") else ("OK: " if tree_ok else "STALE: ") + message)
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
        if retention is not None and not retention[0]:
            print(
                f"Freshness gate failed: a feed has outlived the {args.retained_max_days:g}-day retention limit"
                + (
                    f"; published outputs are also older than {args.max_age_days:g} day(s)"
                    if not tree_ok
                    else ""
                )
                + ".",
                file=sys.stderr,
            )
        elif any("older than the" in message for message in messages):
            print(
                "Freshness gate failed: published outputs are older than "
                f"{args.max_age_days:g} day(s).",
                file=sys.stderr,
            )
        else:
            # Nothing was measurable, so "older than N days" would be a claim the
            # gate never made; name the missing evidence instead.
            print(
                "Freshness gate failed: no usable 'Generated:' header was found "
                f"({' '.join(sorted({m.split(':')[1].strip() for m in messages if ':' in m}))}).",
                file=sys.stderr,
            )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
