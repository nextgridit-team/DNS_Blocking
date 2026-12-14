"""A category table's jump link must land on the heading it names.

Each layer README (services, security, rpz) lists its aggregate categories as
`| [🗄️ Badware Hosters](#badware-hoster) | …`, and the section headings are emitted from
the same label (`### Badware Hosters`). The anchor used to be the group id with `_`→`-`,
so it matched only when the id happened to equal the heading text: 33 of the 33 links in
those tables scrolled nowhere on GitHub.

Both halves are checked here — the anchor equals GitHub's slug for the label in the same
row, and a heading with that slug exists in the file — so neither side can drift alone.
"""

from __future__ import annotations

import re
from pathlib import Path

LAYER_READMES = ("services/README.md", "security/README.md", "rpz/README.md")
REPO_ROOT = Path(__file__).resolve().parents[1]

ROW = re.compile(r"^\| \[(?P<text>[^\]]+)\]\(#(?P<anchor>[^)]+)\) \|")
HEADING = re.compile(r"^(?P<hashes>#{1,6})\s+(?P<title>.+?)\s*$")


def github_slug(text: str) -> str:
    """GitHub's heading anchor: drop punctuation and emoji, one hyphen per space."""
    return re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-")


def table_links(path: Path) -> list:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = ROW.match(line)
        if match:
            # the leading token is the category's emoji
            label = re.sub(r"^\W+\s*", "", match.group("text")).strip()
            rows.append((label, match.group("anchor")))
    return rows


def heading_slugs(path: Path) -> set:
    text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)
    return {
        github_slug(m.group("title"))
        for m in (HEADING.match(line) for line in text.splitlines())
        if m
    }


def test_every_category_link_is_the_slug_of_its_own_label():
    wrong = []
    total = 0
    for name in LAYER_READMES:
        path = REPO_ROOT / name
        for label, anchor in table_links(path):
            total += 1
            if anchor != github_slug(label):
                wrong.append((name, label, anchor, github_slug(label)))
    assert total, "no category rows found — the tables changed shape"
    assert not wrong, f"{len(wrong)} of {total} category links do not match their label, e.g. {wrong[:3]}"


def test_every_category_link_lands_on_a_heading_in_the_same_file():
    missing = []
    for name in LAYER_READMES:
        path = REPO_ROOT / name
        slugs = heading_slugs(path)
        for label, anchor in table_links(path):
            if anchor not in slugs:
                missing.append((name, label, anchor))
    assert not missing, f"{len(missing)} category links name no heading, e.g. {missing[:3]}"


def test_the_generator_agrees_with_the_headings_it_emits():
    """The anchor must be derived from the label, which is what the heading prints."""
    import sys

    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import generator  # noqa: PLC0415

    for group, meta in generator.OUTPUT_CATEGORY_META.items():
        assert generator.get_category_anchor(group) == "#" + github_slug(meta["label"])
