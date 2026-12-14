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


def updates_section() -> str:
    text = README.read_text(encoding="utf-8")
    start = text.index("## Updates")
    end = text.index("## ", start + len("## Updates"))
    return text[start:end]


def test_the_page_tells_the_reader_the_badge_is_not_a_build_signal():
    section = updates_section()
    non_build = [s for s in commit_subjects() if not s.startswith(BUILD_SUBJECT_PREFIX)]

    if not non_build:
        return  # every commit is a build, so a commit badge would be a build badge

    assert "badge" in section, "the Updates section no longer mentions the badge at all"
    assert "counts every\n  commit on `main`" in section or "counts every commit on `main`" in section, (
        f"`main` carries {len(non_build)} non-build commit(s) (e.g. {non_build[0]!r}) that move the "
        f"badge without publishing, and the page does not say the badge counts commits"
    )
    assert "documentation merge" in section, (
        "the page does not name a non-build commit that moves the badge"
    )


def test_the_page_points_at_an_artifact_only_a_build_writes():
    section = updates_section()

    assert "`published_at`" in section, (
        "the page does not name the build-written stamp a reader can trust"
    )
    assert "](feed_inventory.json)" in section
    assert (REPO_ROOT / "feed_inventory.json").is_file()


def test_the_page_does_not_tell_the_reader_to_read_the_badge_as_a_build_date():
    section = updates_section()

    assert "with\n  the badge at the top of this README, or ask" not in section, (
        "the page still tells the reader to compare the feed stamp with the badge alone"
    )
