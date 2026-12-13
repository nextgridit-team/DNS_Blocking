"""Every documented raw URL must name the repository the feeds actually live in.

Issue #69: the per-layer READMEs are rendered from a ``REPO`` constant that
still named the personal ``sparksbenjamin`` account after the project moved to
``nextgridit-team``. Both paths answered 200, so nothing caught it: the release
published two different repositories, and a per-service subscriber copying a URL
out of ``services/README.md`` was handed the legacy one.

These cases pin the canonical slug in the rendered output *and* in the committed
prose, because either half drifting alone produces the same wrong instruction.
"""

from pathlib import Path
import re
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_twisted  # noqa: E402
import generator  # noqa: E402

#: Independent of the generator's constant, so a wrong constant fails here.
CANONICAL_OWNER = "nextgridit-team"
CANONICAL_REPO = "DNS_Blocking"
CANONICAL_SLUG = f"{CANONICAL_OWNER}/{CANONICAL_REPO}"

RAW_URL = re.compile(r"raw\.githubusercontent\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/")

#: Published documents a subscriber may read: the hand-written entry points and
#: the derived machine-readable docs. Generated trees are covered by the layer
#: scan below.
PUBLISHED_DOCS = (
    "README.md",
    "FEED_STATUS.md",
    "PUBLISHING_POLICY.md",
    "llms.txt",
    "llms-full.txt",
    "repo-index.json",
)

#: Trees whose documents are rendered by the generators.
PUBLISHED_LAYERS = ("services", "security", "rpz", "hardening")


def documented_repositories(text: str):
    """Return the (owner, repo) pairs any raw URL in ``text`` points at."""
    return set(RAW_URL.findall(text))


def assert_only_canonical(relative: str) -> None:
    """Fail when ``relative`` documents a raw URL under another repository."""
    found = documented_repositories((REPO_ROOT / relative).read_text(encoding="utf-8"))
    wrong = {pair for pair in found if pair != (CANONICAL_OWNER, CANONICAL_REPO)}
    assert not wrong, (
        f"{relative} documents raw URLs under {sorted(wrong)}; this repository is "
        f"{CANONICAL_SLUG}"
    )


@pytest.mark.parametrize("relative", PUBLISHED_DOCS)
def test_published_document_only_names_the_canonical_repository(relative):
    path = REPO_ROOT / relative
    if not path.is_file():
        pytest.skip(f"{relative} is not on this branch")
    assert_only_canonical(relative)


@pytest.mark.parametrize("layer", PUBLISHED_LAYERS)
def test_generated_layer_documents_only_name_the_canonical_repository(layer):
    documents = sorted((REPO_ROOT / layer).rglob("*.md"))
    assert documents, f"{layer} has no published markdown"
    for path in documents:
        assert_only_canonical(str(path.relative_to(REPO_ROOT)))


def test_no_published_document_carries_the_legacy_account_slug():
    """A prose-only mention drifted back once; check the slug, not just the URLs."""
    offenders = {}
    for relative in PUBLISHED_DOCS + tuple(
        str(path.relative_to(REPO_ROOT))
        for layer in PUBLISHED_LAYERS
        for path in sorted((REPO_ROOT / layer).rglob("*.md"))
    ):
        path = REPO_ROOT / relative
        if not path.is_file():
            continue
        count = path.read_text(encoding="utf-8").count("sparksbenjamin/DNS_Blocking")
        if count:
            offenders[relative] = count
    assert not offenders, f"legacy repository slug still published: {offenders}"


def test_the_url_helper_renders_the_canonical_slug():
    assert generator.get_raw_url(Path("services/recommended/home_safe.txt")) == (
        f"https://raw.githubusercontent.com/{CANONICAL_SLUG}/"
        "main/services/recommended/home_safe.txt"
    )


def test_both_generators_carry_the_canonical_repository():
    """The hardening README is rendered from its own constant, not the main one."""
    assert generator.REPO == CANONICAL_SLUG
    assert generate_twisted.REPO == CANONICAL_SLUG
