"""A published hosts file may claim only what a hosts entry can enforce.

`0.0.0.0 example.com` makes a resolver answer `0.0.0.0` for `example.com` and
still resolve `www.example.com` upstream, so until #117 every shipped hosts list
carried a header that promised whole-domain blocking it could not deliver:

    # Format: Hosts file (0.0.0.0 domain.com) - blocks all subdomains

The repository documented the overstatement in prose instead of fixing the bytes,
which means the reader who only opens the file - the common case - was told
something false by the artifact itself. #117 changed the label the generator
emits and rewrote the 1,405 shipped headers to match.

These cases keep the two halves together: the generator may not emit a claim the
format cannot keep, every published header must be a string the generator can
emit (so a hand-edited header cannot drift away from what the next build writes),
and the guide must quote the header the build actually writes rather than a
remembered version of it.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generator  # noqa: E402

HOSTS_MARKER = "# Format: Hosts file"
BANNED = "blocks all subdomains"
PUBLISHED_ROOTS = ("services", "security", "rpz")


def tracked(pattern: str) -> list[Path]:
    """Return repo-relative paths of tracked files matching one git pathspec.

    A file the current run deleted is still in the index until the publisher commits,
    and the suite runs before that commit. Those paths are dropped here: a generated
    tree that removes a file must not fail the tests that read the tree.
    """
    def ls(*extra: str) -> list[str]:
        return subprocess.run(
            ["git", "ls-files", "-z", *extra, pattern],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split("\0")

    deleted = set(ls("--deleted"))
    return [REPO_ROOT / rel for rel in ls() if rel and rel not in deleted]


def header_lines(path: Path) -> list[str]:
    """Return the comment lines at the top of a feed file, before its records."""
    lines = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.rstrip("\n")
            if stripped and not stripped.startswith(("#", ";")):
                break
            lines.append(stripped)
    return lines


def hosts_feeds() -> list[Path]:
    return [
        path
        for path in tracked("*.txt")
        if path.stat().st_size and any(HOSTS_MARKER in line for line in header_lines(path))
    ]


# --- the generator ---------------------------------------------------------


def test_the_hosts_label_does_not_promise_whole_domain_blocking():
    """The string is the defect; pin it before pinning the files that carry it."""
    label = generator.format_output_label("hosts", False)
    assert BANNED not in label, "the generator still emits a claim a hosts file cannot keep"
    assert label == (
        "# Format: Hosts file (0.0.0.0 domain.com) - blocks the domain, not its subdomains"
    ), "the shipped hosts label changed; rewrite the published headers in the same commit"


def test_the_two_hosts_labels_differ_in_what_they_claim():
    """Exact-hostname mode is honest too, and the two must not collapse together."""
    preserved = generator.format_output_label("hosts", True)
    collapsed = generator.format_output_label("hosts", False)
    assert preserved != collapsed
    assert "exact hostnames preserved" in preserved
    assert BANNED not in preserved


# --- the shipped bytes -----------------------------------------------------


def test_every_published_hosts_header_is_a_string_the_generator_emits():
    """A header nobody can regenerate is a header that will drift on the next build."""
    allowed = {
        generator.format_output_label("hosts", True),
        generator.format_output_label("hosts", False),
    }
    feeds = hosts_feeds()
    assert len(feeds) > 1000, f"only {len(feeds)} hosts feeds found; the scan is broken"
    offenders = []
    for path in feeds:
        marks = [line for line in header_lines(path) if line.startswith(HOSTS_MARKER)]
        if len(marks) != 1 or marks[0] not in allowed:
            offenders.append(f"{path.relative_to(REPO_ROOT)}: {marks!r}")
    assert not offenders, (
        "published hosts headers the generator would not write:\n" + "\n".join(offenders[:10])
    )


def test_no_published_feed_claims_subdomain_blocking():
    """Belt and braces: the phrase cannot come back in any tracked feed file."""
    offenders = []
    for root in PUBLISHED_ROOTS:
        for path in tracked(f"{root}/**/*"):
            if not path.is_file() or not path.stat().st_size:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if BANNED in text:
                offenders.append(str(path.relative_to(REPO_ROOT)))
    assert not offenders, f"{len(offenders)} published files still claim subdomain blocking: {offenders[:5]}"


# --- the guide -------------------------------------------------------------


def test_the_guide_quotes_the_header_the_build_writes():
    """The guide is the evaluator's first read; it must not quote a retired line."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    shipped = generator.format_output_label("hosts", False)
    assert shipped in readme, "the guide does not quote the hosts header the build writes"
    assert BANNED not in readme, "the guide still quotes the retracted claim"


def test_a_hand_edited_header_fails_the_provenance_case(tmp_path, monkeypatch):
    """Mutation check: the provenance case must fail on a header the generator won't write."""
    feed = tmp_path / "feed.txt"
    feed.write_text(
        "# Example\n# Format: Hosts file (0.0.0.0 domain.com) - blocks everything\n0.0.0.0 example.com\n",
        encoding="utf-8",
    )
    marks = [line for line in header_lines(feed) if line.startswith(HOSTS_MARKER)]
    allowed = {
        generator.format_output_label("hosts", True),
        generator.format_output_label("hosts", False),
    }
    assert marks and marks[0] not in allowed
