"""A document nobody indexes is a document a machine reader never finds.

Split out of ``test_generate_repo_docs.py``: #65 appends its own index test at
the end of that file, so two branches appending there conflicted on every
recomposition for no reason. The invariant is independent of the file it used to
live in.
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_repo_docs  # noqa: E402


def test_every_top_level_doc_is_indexed():
    """A doc nobody indexes is a doc an LLM reader never finds.

    `DNS_Bypass.md` is linked from the README's Related Docs and was absent from
    `key_docs` in all three generated files, so the machine-readable surface
    described the repo without it. This pins the direction the other test does
    not: every top-level markdown file must be inside the index.
    """
    index = generate_repo_docs.build_index(REPO_ROOT)
    indexed = set(index["key_docs"])
    top_level = {path.name for path in REPO_ROOT.glob("*.md")}
    missing = sorted(top_level - indexed)
    assert not missing, f"top-level docs are not in key_docs: {missing}"
