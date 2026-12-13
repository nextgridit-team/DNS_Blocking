"""The README's first screen has to carry both doors a reader needs.

A subscriber arrives with one of two questions: "which profile should I take?"
and "this blocked something it should not - where do I say so?". The product
page answers the first and the issues route answers the second, so both belong
above the first heading, not 400 lines down inside the per-client section where
only someone already committed to the format will read them.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"

PRODUCT_PAGE = "https://www.nextgridit.com/products/dns-blocking/"
ISSUES = "https://github.com/nextgridit-team/DNS_Blocking/issues"


def first_screen() -> str:
    """Everything before the first ``## `` heading - what a reader sees first."""
    text = README.read_text(encoding="utf-8")
    parts = re.split(r"^## ", text, maxsplit=1, flags=re.MULTILINE)
    return parts[0]


def test_the_first_screen_links_the_product_page():
    assert PRODUCT_PAGE in first_screen(), (
        "the first screen does not link the canonical product page evaluators use"
    )


def test_the_first_screen_offers_an_issues_route():
    assert ISSUES in first_screen(), (
        "the first screen does not say where to report a wrongly blocked domain"
    )


def test_the_issues_route_is_a_link_not_a_bare_url():
    """A bare URL is not a route a reader can follow from a rendered page."""
    screen = first_screen()
    assert re.search(r"\[[^\]]+\]\(https://github\.com/nextgridit-team/DNS_Blocking/issues\)", screen), (
        "the issues route is present but not marked up as a link"
    )
