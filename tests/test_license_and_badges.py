"""The repository publishes a license, and every badge points at *this* repo.

Issue #23: the README carried a license badge while the tree had no ``LICENSE``,
so shields.io rendered "license: not specified", and the license and
last-commit badges read from ``sparksbenjamin/DNS_Blocking`` while the Actions
badge read from ``nextgridit-team/DNS_Blocking``. A visitor could not tell which
repository was canonical, and the license badge told them nothing at all.

These tests pin the two halves of the fix:

- ``LICENSE`` exists, is the MIT text, and names a copyright holder,
- no README badge or link resolves to a repository other than the canonical one.
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "README.md"
LICENSE = REPO_ROOT / "LICENSE"

#: The repository the README must describe itself as.
CANONICAL_OWNER = "nextgridit-team"
CANONICAL_REPO = "DNS_Blocking"

#: Any ``github.com/<owner>/<repo>`` reference, including shields.io endpoints
#: of the form ``img.shields.io/github/<kind>/<owner>/<repo>`` and
#: ``raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>``.
GITHUB_URL = re.compile(
    r"(?:github\.com|raw\.githubusercontent\.com)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)"
)


def test_license_file_exists():
    assert LICENSE.is_file(), "the repository has no LICENSE file"


def test_license_is_mit_and_names_a_holder():
    text = LICENSE.read_text(encoding="utf-8")
    assert text.startswith("MIT License"), "LICENSE is not the MIT text"
    assert "Copyright (c)" in text, "LICENSE has no copyright line"


def test_readme_badges_resolve_to_the_canonical_repository():
    foreign = sorted(
        {
            f"{owner}/{repo}"
            for owner, repo in GITHUB_URL.findall(README.read_text(encoding="utf-8"))
            if repo == CANONICAL_REPO and owner != CANONICAL_OWNER
        }
    )
    assert not foreign, (
        "README points at the same repository under a different account: "
        + ", ".join(foreign)
    )


def test_readme_license_badge_targets_the_canonical_repository():
    text = README.read_text(encoding="utf-8")
    assert (
        f"img.shields.io/github/license/{CANONICAL_OWNER}/{CANONICAL_REPO}" in text
    ), "the license badge does not read from the canonical repository"
