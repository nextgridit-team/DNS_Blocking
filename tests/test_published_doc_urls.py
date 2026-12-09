"""Every documented raw URL must name the repository the feeds actually live in.

Issue #69: the per-layer READMEs are rendered by ``build_profile_readme`` from a
``REPO`` constant that still named the personal ``sparksbenjamin`` account after
the project moved to ``nextgridit-team``. Both paths answered 200, so nothing
caught it: the release simply published two different repositories, and a
per-service subscriber copying a URL out of ``services/README.md`` got the
legacy one.

These cases pin the canonical slug in the rendered output *and* in the committed
prose, because either half drifting alone produces the same wrong instruction.
"""

from pathlib import Path
import re
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402

#: Independent of the generator's constant, so a wrong constant fails here.
CANONICAL_OWNER = "nextgridit-team"
CANONICAL_REPO = "DNS_Blocking"

RAW_URL = re.compile(r"raw\.githubusercontent\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/")

#: Published documents a subscriber may read. Generated trees plus the top-level
#: entry points; tests and scratch notes are not published.
PUBLISHED_DOCS = (
    "README.md",
    "services/README.md",
    "security/README.md",
    "rpz/README.md",
    "hardening/README.md",
    "FEED_STATUS.md",
    "PUBLISHING_POLICY.md",
)


def documented_repositories(text: str):
    """Return the (owner, repo) pairs any raw URL in ``text`` points at."""
    return set(RAW_URL.findall(text))


@pytest.mark.parametrize("relative", PUBLISHED_DOCS)
def test_published_document_only_names_the_canonical_repository(relative):
    path = REPO_ROOT / relative
    if not path.is_file():
        pytest.skip(f"{relative} is not on this branch")
    found = documented_repositories(path.read_text(encoding="utf-8"))
    wrong = {pair for pair in found if pair != (CANONICAL_OWNER, CANONICAL_REPO)}
    assert not wrong, (
        f"{relative} documents raw URLs under {sorted(wrong)}; this repository is "
        f"{CANONICAL_OWNER}/{CANONICAL_REPO}"
    )


def test_no_published_document_carries_the_legacy_account_slug():
    """A prose-only mention drifted back once; check the slug, not just the URLs."""
    offenders = {}
    for relative in PUBLISHED_DOCS:
        path = REPO_ROOT / relative
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        count = text.count("sparksbenjamin/DNS_Blocking")
        if count:
            offenders[relative] = count
    assert not offenders, f"legacy repository slug still published: {offenders}"


def test_the_url_helper_renders_the_canonical_slug():
    assert generator.get_raw_url(Path("services/recommended/home_safe.txt")) == (
        f"https://raw.githubusercontent.com/{CANONICAL_OWNER}/{CANONICAL_REPO}/"
        "main/services/recommended/home_safe.txt"
    )


def test_every_markdown_file_under_a_published_layer_is_canonical():
    """New generated documents are covered without editing the list above."""
    wrong = {}
    for layer in ("services", "security", "rpz", "hardening"):
        for path in sorted((REPO_ROOT / layer).rglob("*.md")):
            found = documented_repositories(path.read_text(encoding="utf-8"))
            bad = {pair for pair in found if pair != (CANONICAL_OWNER, CANONICAL_REPO)}
            if bad:
                wrong[str(path.relative_to(REPO_ROOT))] = sorted(bad)
    assert not wrong, f"published layer documents name another repository: {wrong}"
