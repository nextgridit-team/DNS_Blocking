#!/usr/bin/env python3
"""Fail when the committed blocklist trees stop being refreshed.

The daily Update workflow failed every day from 2026-10-21 to 2026-12-06 with
nothing surfacing it: a failing scheduled run changes no badge, opens no issue
and notifies nobody, so the published trees simply aged. This gate reads the
``Generated:`` header the writers already put in every file and turns "the
pipeline stopped producing" into a failed run that names the age and the file.

It reads the working tree by default, which is the wrong tree to read when the
checkout is behind: with ``--ref origin/main`` the same question is answered from
the published revision, and a behind checkout warns instead of quietly looking
like a dead publisher.
"""

import argparse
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


def newest_generated_in_ref(
    ref: str, paths: Sequence[str], cwd: Optional[Path] = None
) -> Tuple[Optional[datetime], Optional[str]]:
    """Return the newest ``Generated:`` header inside ``ref``, without checking it out.

    The gate used to answer only "how old is what I have checked out", which is a
    different question from "how old is what was published" (issue #71). One
    ``git grep`` answers the second one in a fraction of a second, because git
    decompresses the blobs but only the matching header lines come back.
    """
    result = _git(
        ["grep", "-m", "1", "-i", "-I", "-e", "generated:", ref, "--", *paths],
        cwd,
    )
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
        path, _, text = rest.partition(":")
        match = GENERATED_RE.search(text)
        if not match:
            continue
        stamp = parse_generated_timestamp(match.group(1))
        if stamp is not None and (newest is None or stamp > newest):
            newest, newest_path = stamp, path
    return newest, newest_path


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
        try:
            newest, newest_path = newest_generated_in_ref(ref, paths, cwd)
        except RuntimeError as error:
            return False, [f"{ref}: cannot read headers from the revision ({error})"]
        if newest is None:
            messages.append(f"{ref}: no 'Generated:' header found on the checked paths")
            return False, messages
        # A stamp ahead of the reference clock is a clock-skew artefact, not a
        # negative age; report it as zero rather than printing "-2.6 days old".
        age_days = max(0.0, (reference - newest).total_seconds() / 86400)
        where = f"{ref}:{newest_path}"
        if (reference - newest).total_seconds() > limit:
            messages.append(
                f"{where}: newest 'Generated:' header is {age_days:.1f} days old "
                f"({newest.isoformat()}), older than the {max_age_days:g}-day limit"
            )
            return False, messages
        messages.append(
            f"{where}: newest 'Generated:' header is {age_days:.1f} days old "
            f"({newest.isoformat()}) — within the {max_age_days:g}-day limit"
        )
        return True, messages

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


def render_summary(fresh: bool, messages: Sequence[str], max_age_days: float) -> str:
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
    fresh, messages = check_paths(paths, args.max_age_days, now, ref=args.ref)
    behind = None if args.ref else checkout_behind()
    if behind:
        messages = [f"warning: {behind}", *messages]
    for message in messages:
        print(message if message.startswith("warning:") else ("OK: " if fresh else "STALE: ") + message)
    if args.output:
        with open(args.output, "a", encoding="utf-8") as handle:
            handle.write(render_summary(fresh, messages, args.max_age_days) + "\n")
    if not fresh:
        print(
            f"Freshness gate failed: published outputs are older than {args.max_age_days:g} day(s).",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
