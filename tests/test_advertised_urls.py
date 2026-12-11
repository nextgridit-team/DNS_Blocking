"""Every subscription URL the release prints must point at a file it ships.

The READMEs are the product: a subscriber copies a ``raw.githubusercontent.com``
URL out of one and points Pi-hole, AdGuard or Unbound at it. Nothing checked
that those URLs still name a path in this tree. A renamed or retired category
file leaves the page advertising a URL that 404s, and every existing test stays
green because they look at the feeds, not at the promises about them.

Three things are asserted, all offline:

* the path in every advertised raw URL exists in this tree;
* the ref is ``main``, except for a URL the page explicitly offers as a pin to
  roll back to -- a pinned commit SHA is a stable subscription only until
  someone forgets it, and a topic branch is not one at all;
* the advertised feed URLs are the published trees (``services/``,
  ``security/``, ``rpz/``), not scratch directories.

Live serving is a different question and is measured by
``scripts/verify_published_load.py``; this test is about the promise itself.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

#: ``https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>``
RAW_URL = re.compile(
    r"https://raw\.githubusercontent\.com/"
    r"(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/"
    r"(?P<ref>[^/\s)\"'`]+)/(?P<path>[^\s)\"'`]+)"
)

#: The pages a subscriber actually reads.
ADVERTISING_PAGES = ("README.md", "services/README.md", "security/README.md",
                     "rpz/README.md", "hardening/README.md", "tunneling/README.md")

#: Trees whose files are handed out as subscriptions, and the page that hands
#: each one out. A page advertising a file from a different tree is how a
#: copy-paste edit turns into a link to the wrong feed.
PAGE_TREES = {
    "services/README.md": ("services/",),
    "security/README.md": ("security/",),
    "rpz/README.md": ("rpz/",),
    "hardening/README.md": ("hardening/",),
    "tunneling/README.md": ("tunneling/",),
}


#: Wording that marks a pinned URL as a deliberate rollback target rather than a
#: subscription. The guide's rollback section is the only legitimate case.
PIN_CONTEXT = ("roll back", "rollback", "roll-back", "pinned", "pin the")


def _urls():
    seen = []
    for page in ADVERTISING_PAGES:
        path = REPO_ROOT / page
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in RAW_URL.finditer(text):
            window = text[max(0, match.start() - 400):match.end() + 400].lower()
            seen.append((
                page,
                match.group("ref"),
                match.group("path").strip(".,;:)"),
                any(token in window for token in PIN_CONTEXT),
            ))
    return seen


def test_the_pages_advertise_real_urls_at_all():
    urls = _urls()
    assert len(urls) > 100, f"only {len(urls)} subscription URLs found; the scan is broken"


def test_every_advertised_url_names_a_file_this_tree_ships():
    missing = [
        f"{page}: {path}"
        for page, _ref, path, _pin in _urls()
        if not (REPO_ROOT / path).is_file()
    ]
    assert not missing, (
        "these advertised URLs do not exist in the tree, so a subscriber gets a 404: "
        + "; ".join(sorted(set(missing))[:10])
    )


def test_every_advertised_url_uses_the_stable_ref():
    unstable = sorted({
        (page, ref) for page, ref, _path, pin_context in _urls()
        if ref != "main" and not pin_context
    })
    assert not unstable, (
        "subscription URLs must use the stable 'main' ref; a pinned commit or branch "
        "ref is only allowed where the page offers it as a rollback target: "
        + "; ".join(f"{page} -> {ref}" for page, ref in unstable[:10])
    )


def test_each_page_only_advertises_its_own_tree():
    strays = sorted({
        (page, path)
        for page, _ref, path, _pin in _urls()
        if page in PAGE_TREES
        and path.endswith((".txt", ".rpz"))
        and not path.startswith(PAGE_TREES[page])
    })
    assert not strays, (
        "a page advertises a feed from another tree: "
        + "; ".join(f"{page}: {path}" for page, path in strays[:10])
    )
