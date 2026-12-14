"""How a subscriber confirms a new build must be answerable from what the build writes.

`main` carries two kinds of commit: builds (subject `Update …`, they rewrite the
generated trees and the inventory) and everything else (code, tests, docs). A badge
that counts commits cannot tell them apart, so "compare the feed's `Generated:`
line with the badge" reports a stale subscription on every day a documentation
merge lands after the build.

The claim is pinned against the history rather than against today's tip: as long as
`main` carries a non-build commit, the page must say that the badge tracks commits
and must point a reader at an artifact only a build writes.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"
REF = "origin/main"

#: A build rewrites the generated trees; its subject has always started with this.
BUILD_SUBJECT_PREFIX = "Update "


def commit_subjects() -> list:
    out = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "log", "--format=%s", REF],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    return [line for line in out if line.strip()]


def updates_area() -> str:
    """The `## Updates` section and all of its `###` subsections.

    Sliced on headings at the start of a line, so a `###` subheading does not end the
    scope: the badge is discussed in two places inside this area, and a scope that
    stopped at the first subheading would read one and pin neither.
    """
    text = README.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    start = next(i for i, line in enumerate(lines) if line.rstrip() == "## Updates")
    end = next(
        (i for i in range(start + 1, len(lines)) if re.match(r"^## ", lines[i])),
        len(lines),
    )
    return re.sub(r"\s+", " ", "".join(lines[start:end]))


def badge_sentences(area: str) -> list:
    return [s.strip() for s in re.split(r"(?<=\.)\s+", area) if "badge" in s]


def test_the_page_tells_the_reader_the_badge_is_not_a_build_signal():
    area = updates_area()
    non_build = [s for s in commit_subjects() if not s.startswith(BUILD_SUBJECT_PREFIX)]

    if not non_build:
        return  # every commit is a build, so a commit badge would be a build badge

    assert "badge" in area, "the Updates area no longer mentions the badge at all"
    assert "counts every commit on `main`" in area, (
        f"`main` carries {len(non_build)} non-build commit(s) (e.g. {non_build[0]!r}) that move the "
        f"badge without publishing, and the page does not say the badge counts commits"
    )
    assert "documentation merge" in area and "without republishing" in area, (
        "the page does not say a non-publish commit moves the badge without republishing a feed"
    )


def test_no_sentence_in_the_updates_area_calls_the_badge_a_build():
    """Every sentence about the badge must allow that it moves without a build.

    Two contradictory sentences shipped 22 lines apart in this area once already, so
    the check reads the whole area and demands that any sentence naming the badge and
    a build also says *commit* — i.e. describes what the badge counts.
    """
    offenders = [
        sentence
        for sentence in badge_sentences(updates_area())
        if re.search(r"\bbuild\b", sentence) and "commit" not in sentence
    ]
    assert not offenders, (
        "these sentences in the Updates area describe the badge as a build without "
        f"saying it counts commits: {offenders}"
    )


def test_the_page_points_at_an_artifact_only_a_build_writes():
    area = updates_area()

    assert "`published_at`" in area and "which only a build writes" in area, (
        "the page does not say which artifact only a build writes"
    )
    assert "](feed_inventory.json)" in area
    assert (REPO_ROOT / "feed_inventory.json").is_file()


def test_the_page_does_not_tell_the_reader_to_read_the_badge_as_a_build_date():
    area = updates_area()

    assert "with the badge at the top of this README, or ask" not in area, (
        "the page still tells the reader to compare the feed stamp with the badge alone"
    )
