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
import subprocess
from typing import Optional
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

#: ``https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>``
RAW_URL = re.compile(
    r"https://raw\.githubusercontent\.com/"
    r"(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/"
    r"(?P<ref>[^/\s)\"'`]+)/(?P<path>[^\s)\"'`]+)"
)

#: A rollback target must be a commit sha (7-40 hex chars), never a moving name.
PIN_SHA = re.compile(r"[0-9a-f]{7,40}")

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


def _git(*args: str, root: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    """Run read-only git plumbing against a repository's object database."""
    return subprocess.run(
        ("git",) + args,
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )


def _commit(ref: str, root: Path = REPO_ROOT):
    """The full sha ``ref`` names, or None when this clone does not carry it."""
    result = _git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", root=root)
    return result.stdout.strip() if result.returncode == 0 else None


def _path_at(sha: str, path: str, root: Path = REPO_ROOT) -> bool:
    """Is ``path`` a file in the tree of commit ``sha``?

    Reads the *tree*, never the blob: a filtered checkout can answer this
    offline, and proving a pin names a 23 MB published file never has to
    download that file.
    """
    result = _git("ls-tree", "--name-only", sha, "--", path, root=root)
    return result.returncode == 0 and bool(result.stdout.strip())


def _is_shallow(root: Path = REPO_ROOT) -> bool:
    """A shallow clone cannot answer questions about commits it never fetched."""
    return _git("rev-parse", "--is-shallow-repository", root=root).stdout.strip() == "true"


def _is_ancestor(sha: str, ref: str, root: Path = REPO_ROOT) -> bool:
    """Was commit ``sha`` ever published on ``ref``?"""
    return _git("merge-base", "--is-ancestor", sha, ref, root=root).returncode == 0


def _published_ref(root: Path = REPO_ROOT) -> Optional[str]:
    """The ref this checkout knows the published branch by, or ``None``.

    A ``pull_request`` checkout is a detached HEAD carrying no local ``main``, so
    comparing a pin against the literal name ``main`` there does not answer "is
    this on the published branch" - it fails the command that would have said
    yes, and a correct rollback pin reds CI. Ask the remote-tracking ref first
    and fall back to a local branch only when the checkout has no remote.
    """
    for candidate in ("origin/HEAD", "origin/main", "main"):
        if _git("rev-parse", "--verify", "--quiet", candidate, root=root).returncode != 0:
            continue
        if candidate != "origin/HEAD":
            return candidate
        name = _git("rev-parse", "--abbrev-ref", "origin/HEAD", root=root).stdout.strip()
        if name and name != "origin/HEAD":
            return name
    return None


def _fetch_history(root: Path = REPO_ROOT) -> bool:
    """Fetch the commits a shallow clone is missing, without their blobs.

    ``actions/checkout`` clones at depth 1 unless told otherwise, so the history
    a rollback pin has to be checked against is simply absent in CI. Fetching
    the commit graph and trees costs a few megabytes here (the published feeds
    themselves are the gigabyte part of this repository) and makes the question
    answerable; the plain re-fetch is the fallback for a server that does not
    support partial clones.
    """
    attempts = (
        ("fetch", "--unshallow", "--filter=blob:none", "--quiet", "origin"),
        ("fetch", "--unshallow", "--quiet", "origin"),
        ("fetch", "--depth=2147483647", "--quiet", "origin"),
    )
    for args in attempts:
        if _git(*args, root=root).returncode == 0 and not _is_shallow(root):
            return True
    return False


def _urls(root: Path = REPO_ROOT):
    seen = []
    for page in ADVERTISING_PAGES:
        path = root / page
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


def _pinned_refs(root: Path = REPO_ROOT):
    """Distinct (page, ref, path) for every URL offered as a rollback target."""
    return sorted({
        (page, ref, path)
        for page, ref, path, pin_context in _urls(root)
        if pin_context and ref != "main"
    })


def verify_pins(root: Path = REPO_ROOT):
    """Judge every pinned rollback URL. Returns ``(defects, unresolved)``.

    A defect is a pin that exists but does not hold up: no such file in that
    commit, or a commit that never reached ``main``. Unresolved is a pin this
    clone cannot see at all -- which, in a shallow clone, is a statement about
    the clone and not about the pin, so the caller has to say which. Fetching
    history (commits and trees, no blobs) turns the second into the first.
    """
    pins = _pinned_refs(root)
    if pins and _is_shallow(root):
        # A shallow clone can carry the pinned object (a tag, another branch's
        # tip) without carrying the path between it and `main`, and then
        # `merge-base --is-ancestor` answers "no" for a commit that is an
        # ancestor. That is a fact about the clone, not about the pin, so the
        # fetch is attempted whatever the object database already holds, and a
        # verdict from a still-shallow graph is reported as unresolved.
        _fetch_history(root)
    shallow = _is_shallow(root)

    defects, unresolved = [], []
    for page, ref, path in pins:
        sha = _commit(ref, root=root)
        if sha is None:
            if _is_shallow(root):
                unresolved.append(f"{page} -> {ref}")
            else:
                defects.append(f"{page} -> {ref} is not a commit in this repository")
            continue
        if not _path_at(sha, path, root=root):
            defects.append(f"{page} -> {ref} has no {path}")
        else:
            published = _published_ref(root)
            if published is None:
                unresolved.append(f"{page} -> {ref}: no published branch in this checkout")
            elif not _is_ancestor(sha, published, root=root):
                if shallow:
                    # The graph stops at the shallow boundary, so "not an
                    # ancestor" cannot be distinguished from "not fetched".
                    unresolved.append(
                        f"{page} -> {ref}: this clone is shallow and cannot say "
                        f"whether it is on {published}; fetch history and re-run"
                    )
                else:
                    defects.append(f"{page} -> {ref} is not on {published}'s history")
    return defects, unresolved


def test_a_pinned_rollback_ref_is_a_commit_sha_not_a_moving_name():
    """A rollback target has to mean one fixed set of bytes.

    `releases/latest`, a branch name or a tag can be re-pointed, which turns a
    documented rollback into whatever the maintainer last published - the same
    failure the `main`-only rule prevents, wearing a rollback excuse.
    """
    moving = sorted({
        (page, ref) for page, ref, _path in _pinned_refs()
        if not PIN_SHA.fullmatch(ref or "")
    })
    assert not moving, (
        "a rollback URL must pin a commit sha, not a moving ref: "
        + "; ".join(f"{page} -> {ref}" for page, ref in moving)
    )


def test_a_pinned_rollback_ref_contains_the_file_it_rolls_back_to():
    """`main` is checked by file existence; a pin has to be checked in its own history.

    Pointing a rollback at a commit that predates the feed, or at one from a
    different repository, serves a 404 exactly like an unpinned URL naming a
    renamed file - the check #96 exists for, one level deeper.

    A clone that never fetched that commit cannot answer the question, and the
    first revision of this test answered it by skipping. That made the only
    check standing behind a subscriber's rollback target *absent in CI*, whose
    checkout is depth 1: the page advertised a pin, the suite reported green,
    and nothing had looked. Missing history is now fetched (commits and trees
    only, no feed bytes) and an unanswerable pin fails instead of skipping.
    """
    defects, unresolved = verify_pins()
    assert not defects, (
        "a rollback URL points at bytes this repository never published: "
        + "; ".join(defects[:10])
    )
    assert not unresolved, (
        "this clone cannot see the commits these rollback URLs pin, so the check "
        "cannot be made: " + "; ".join(unresolved[:10])
        + ". Fetch history (`git fetch --unshallow`) and re-run."
    )


def _git_ok(*args, root):
    done = _git(*args, root=root)
    assert done.returncode == 0, f"git {' '.join(args)} failed: {done.stderr}"
    return done


def test_a_shallow_clone_that_holds_the_pin_reports_it_unresolved_not_broken(tmp_path):
    """The scheduled publish checkout is depth 1, and "cannot tell" is not "bad".

    A shallow clone can carry the pinned commit -- fetched as a tag, or as
    another branch's tip -- without carrying the commits between it and `main`.
    ``git merge-base --is-ancestor`` then exits 1 for a commit that really is an
    ancestor, and reading that as a defect reds the publish job for a correct
    rollback pin (the run on 2026-12-13 did exactly that). When history cannot
    be fetched, the honest verdict is unresolved.
    """
    origin = tmp_path / "origin"
    origin.mkdir()
    _git_ok("init", "-q", "-b", "main", ".", root=origin)
    _git_ok("config", "user.email", "t@example.invalid", root=origin)
    _git_ok("config", "user.name", "t", root=origin)
    (origin / "list.txt").write_text("0.0.0.0 a.example\n", encoding="utf-8")
    _git_ok("add", "list.txt", root=origin)
    _git_ok("commit", "-qm", "first", root=origin)
    _git_ok("tag", "pin1", root=origin)
    (origin / "README.md").write_text("rollback: pin", encoding="utf-8")
    _git_ok("add", "README.md", root=origin)
    _git_ok("commit", "-qm", "second", root=origin)
    pinned = _git_ok("rev-parse", "--short=9", "pin1", root=origin).stdout.strip()

    work = tmp_path / "work"
    done = subprocess.run(
        ("git", "clone", "-q", "--depth", "1", origin.as_uri(), str(work)),
        capture_output=True, text=True,
    )
    assert done.returncode == 0, done.stderr
    # Carry the pinned commit without the path between it and the tip.
    _git_ok("fetch", "-q", "--depth=1", "origin", "+refs/tags/pin1:refs/tags/pin1", root=work)
    # A publisher whose fetch cannot reach the remote: the state CI was in.
    _git_ok("remote", "set-url", "origin", str(tmp_path / "gone"), root=work)
    (work / "README.md").write_text(
        "To roll back, pin "
        f"https://raw.githubusercontent.com/o/r/{pinned}/list.txt\n",
        encoding="utf-8",
    )

    assert _is_shallow(work) is True
    assert _commit(pinned, root=work) is not None, "the pinned object should be present"
    assert _is_ancestor(pinned, "origin/main", root=work) is False, "shallow graph lies here"

    defects, unresolved = verify_pins(work)
    assert defects == [], "an answerable-looking 'no' from a shallow graph is not a defect"
    assert unresolved and "shallow" in unresolved[0]
