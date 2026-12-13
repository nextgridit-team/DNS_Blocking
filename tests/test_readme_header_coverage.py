"""Every header line a subscriber downloads must be explained on the page.

The files publish a comment block that the subscriber reads first: the build
stamp, the format, and — since provenance moved into the bytes — the upstream the
names were fetched from. A line nobody explains is a line the reader has to guess
at, and the guessing is worst where it matters: `Source:` is a URL, `Dropped:`
says the file is short of the count printed beside it.

This test derives the header vocabulary from the shipped tree rather than from a
list someone maintains: comment lines in the first lines of every published file
are collected, and each *kind* must be documented in `README.md`. That way a new
header line added to the generator fails here until the page explains it.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"

HEADER_SCAN_LINES = 12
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
}


def published_files() -> list:
    return sorted(
        path
        for pattern in ("services/**/*.txt", "security/**/*.txt", "rpz/**/*.rpz")
        for path in REPO_ROOT.glob(pattern)
    )


def header_keys() -> set:
    keys = set()
    for path in published_files():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:HEADER_SCAN_LINES]:
            match = KEY_LINE.match(line)
            if match:
                keys.add(match.group("key").strip())
    return keys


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


def test_the_page_shows_a_service_header_not_only_a_bundle_header():
    """A bundle's header cannot teach a reader what `Source:` means."""
    text = README.read_text(encoding="utf-8")

    assert "`Source:`" in text
    assert "`Category:`" in text
    # The example must be synthetic, not a copy of a file that moves every build.
    example = text.split("`Source:`", 1)[0].rsplit("```", 2)[1]
    assert "example.invalid" in example
    assert "nextgridit-team/DNS_Blocking" not in example


def test_the_page_says_the_generated_stamp_is_ours_not_the_upstream_s():
    """The one claim that stops a reader treating `Generated:` as upstream health."""
    text = README.read_text(encoding="utf-8")

    assert "our clock, not the upstream's" in text
