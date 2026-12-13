"""The guide may not quote a feed size it cannot keep.

`README.md` is the subscriber-facing guide and it ships in the same tree as the
feeds, but it is *edited* by hand while the feeds are rewritten by the daily
publisher. Any absolute size printed in the guide is therefore wrong by the
next publish: on 2026-12-13 the guide said `Home Safe` = 917,488 entries while
the build four hours later served 917,388, and `Security` = 709,588 while the
same build served 709,475. Nobody notices, because nothing checks.

The guide's own rule, kept from the earlier review rounds, is that a printed
number must be the output of the command printed beside it. A number that
describes a file the reader has not downloaded yet cannot satisfy that rule, so
the guide states the *shape* of the count instead — the header line each file
carries (`Original domains (before deduplication): <n>`), the fact that records
never exceed it, and the `; Dropped:` line that explains a shortfall — and
tells the reader to read the numbers off their own copy.

These cases pin both halves of that: the prose stays number-free, and the
prose's claims about the shipped headers are true of the tree as committed.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"

#: One comma-grouped integer of four or more digits, e.g. `1,446`, `917,488`.
#: Deliberately not a bare `709475`: that shape collides with ports, byte
#: offsets and revision ids in prose this test has no business rejecting.
THOUSANDS = re.compile(r"\b\d{1,3}(?:,\d{3})+\b")

#: The three feeds the guide names in its size paragraph, with the comment
#: character their header uses.
FEEDS = {
    "services/recommended/home_safe.txt": "#",
    "security/recommended/security.txt": "#",
    "rpz/recommended/security.rpz": ";",
}


@pytest.mark.parametrize("path", sorted(FEEDS))
def test_every_named_feed_states_its_input_in_its_header(path: str) -> None:
    header = "\n".join((REPO_ROOT / path).read_text(errors="ignore").splitlines()[:8])
    assert "Original domains (before deduplication):" in header, (
        f"{path} no longer names its own input in the header the guide quotes"
    )


@pytest.mark.parametrize("path", sorted(FEEDS))
def test_a_feed_never_serves_more_records_than_it_states(path: str) -> None:
    """The claim the guide makes: records sit at or under the stated input."""
    lines = (REPO_ROOT / path).read_text(errors="ignore").splitlines()
    marker = "Original domains (before deduplication):"
    stated = int(next(l.split(marker, 1)[1].strip() for l in lines[:8] if marker in l))
    if path.endswith(".rpz"):
        served = sum(1 for l in lines if l.strip().endswith(" CNAME ."))
    else:
        served = sum(1 for l in lines if re.match(r"^0\.0\.0\.0 \S", l))
    assert served <= stated, f"{path} serves {served} records but states {stated}"


@pytest.mark.parametrize("path", sorted(FEEDS))
def test_an_rpz_shortfall_is_explained_in_the_header(path: str) -> None:
    """An RPZ file serves one record per name, so a shortfall has a cause.

    The hosts variants are exempt: their header states the input *before
    deduplication*, so serving fewer is normal and the header already says why.
    """
    if not path.endswith(".rpz"):
        pytest.skip("hosts variants state a pre-deduplication count")
    lines = (REPO_ROOT / path).read_text(errors="ignore").splitlines()
    marker = "Original domains (before deduplication):"
    stated = int(next(l.split(marker, 1)[1].strip() for l in lines[:8] if marker in l))
    served = sum(1 for l in lines if l.strip().endswith(" CNAME ."))
    if served == stated:
        return
    header = "\n".join(lines[:12])
    assert "Dropped:" in header, (
        f"{path} serves {served} of {stated} and its header does not say why"
    )


def test_the_guide_quotes_no_feed_size() -> None:
    text = README.read_text()
    quoted = sorted(set(THOUSANDS.findall(text)))
    assert not quoted, (
        "README.md prints feed sizes it cannot keep up to date "
        f"({', '.join(quoted)}); point the reader at the header line instead"
    )


def test_the_guide_still_says_where_the_numbers_come_from() -> None:
    """Removing the numbers is only honest if the reader is told what to read."""
    text = README.read_text()
    assert "Original domains (before deduplication): <n>" in text
    assert "Dropped: <k> name(s) too long" in text
