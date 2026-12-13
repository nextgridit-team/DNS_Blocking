"""The rollback-pin check has to run where the pin is read, not only locally.

``tests/test_advertised_urls.py`` verifies a documented rollback pin by asking
the object database two questions: does that commit's tree contain the path the
page advertises, and is the commit on ``main``'s history. Both need commits the
default CI checkout does not have -- ``actions/checkout`` clones at depth 1 --
so the first revision of that check answered "unknown" with ``pytest.skip``.
Green suite, unverified claim, exactly the shape #64 is about.

These cases drive the check against throw-away repositories, so the behaviour is
pinned by fixtures instead of by whatever the ambient clone happens to carry:

* a pin that exists, contains the path and is on ``main`` verifies;
* a pin that is not in the repository, or never reached ``main``, is a defect;
* a depth-1 clone cannot answer, and fetching history makes it able to;
* a depth-1 clone that cannot reach its origin says so instead of passing;
* the path question is answered from trees, so a blob-filtered clone never
  downloads the feed bytes (the published files are the gigabyte part of this
  repository).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_advertised_urls as tau  # noqa: E402

FEED = "services/categories/url_shortener.txt"


def _run(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(("git",) + args, cwd=cwd, capture_output=True, text=True, check=False)


def _page(pin: str, path: str = FEED) -> str:
    """A README offering ``pin`` as the rollback target, the way the guide does."""
    return (
        "# Fixture\n\n"
        "## Stable URLs And Rollback\n\n"
        "- **Roll back by pinning.** Swap the client's URL for the previous build "
        f"([{Path(path).name} at {pin[:7]}](https://raw.githubusercontent.com/"
        f"nextgridit-team/DNS_Blocking/{pin}/{path})).\n"
    )


def _repo(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Two builds on ``main``, one commit on a branch that never merged."""
    root = tmp_path / "origin"
    root.mkdir()
    _run("init", "-q", "-b", "main", cwd=root)
    _run("config", "user.email", "fixture@example.invalid", cwd=root)
    _run("config", "user.name", "fixture", cwd=root)
    # A file:// clone can only use --filter when the serving repo allows it.
    _run("config", "uploadpack.allowFilter", "true", cwd=root)

    def commit(message: str, files: dict) -> str:
        for name, content in files.items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        _run("add", "-A", cwd=root)
        _run("commit", "-q", "-m", message, cwd=root)
        return _run("rev-parse", "HEAD", cwd=root).stdout.strip()

    first = commit("first build", {FEED: "0.0.0.0 short.example\n", "README.md": "build one\n"})
    second = commit(
        "second build",
        {FEED: "0.0.0.0 short.example\n0.0.0.0 link.example\n", "README.md": _page(first)},
    )
    _run("checkout", "-q", "-b", "side", cwd=root)
    side = commit("never merged", {"services/categories/never.txt": "0.0.0.0 side.example\n"})
    _run("checkout", "-q", "main", cwd=root)
    return root, {"first": first, "second": second, "side": side}


def test_a_pin_that_names_a_published_file_verifies(tmp_path):
    root, shas = _repo(tmp_path)

    defects, unresolved = tau.verify_pins(root)

    assert (defects, unresolved) == ([], [])
    assert tau._path_at(shas["first"], FEED, root=root)
    assert tau._is_ancestor(shas["first"], "main", root=root)


def test_a_pin_that_predates_the_file_is_a_defect(tmp_path):
    root, shas = _repo(tmp_path)
    # Advertise the category file that only exists on the side branch, at a pin
    # that predates it: exactly "a rollback URL that serves a 404".
    (root / "README.md").write_text(
        _page(shas["second"], "services/categories/never.txt"), encoding="utf-8"
    )
    _run("commit", "-q", "-am", "bad rollback link", cwd=root)

    defects, unresolved = tau.verify_pins(root)

    assert unresolved == []
    assert len(defects) == 1 and "has no services/categories/never.txt" in defects[0]


def test_a_pin_off_main_is_a_defect_even_though_the_commit_exists(tmp_path):
    root, shas = _repo(tmp_path)
    (root / "README.md").write_text(
        _page(shas["side"], "services/categories/never.txt"), encoding="utf-8"
    )
    _run("commit", "-q", "-am", "roll back to a branch", cwd=root)

    defects, unresolved = tau.verify_pins(root)

    assert unresolved == []
    assert len(defects) == 1 and "is not on main's history" in defects[0]


def test_a_pin_this_repository_does_not_carry_is_a_defect(tmp_path):
    root, _shas = _repo(tmp_path)
    (root / "README.md").write_text(
        _page("0123456789abcdef0123456789abcdef01234567"), encoding="utf-8"
    )
    _run("commit", "-q", "-am", "invent a commit", cwd=root)

    defects, unresolved = tau.verify_pins(root)

    assert unresolved == []
    assert len(defects) == 1 and "is not a commit in this repository" in defects[0]


def test_a_depth_one_clone_cannot_answer_and_fetching_history_fixes_that(tmp_path, monkeypatch):
    """The CI shape: depth 1, a documented pin, and no history to check it against."""
    root, shas = _repo(tmp_path)
    clone = tmp_path / "clone"
    _run("clone", "-q", "--depth", "1", f"file://{root}", str(clone), cwd=tmp_path)

    assert tau._is_shallow(root=clone)
    assert tau._commit(shas["first"], root=clone) is None, "depth 1 carried a commit it should not"

    monkeypatch.setenv("GIT_NO_LAZY_FETCH", "1")
    defects, unresolved = tau.verify_pins(clone)

    assert (defects, unresolved) == ([], []), "the check has to fetch and then judge"
    assert not tau._is_shallow(root=clone)
    assert tau._commit(shas["first"], root=clone) == shas["first"]
    assert tau._path_at(shas["first"], FEED, root=clone)
    assert tau._is_ancestor(shas["first"], "main", root=clone)


def test_a_depth_one_clone_that_cannot_fetch_says_so_instead_of_passing(tmp_path):
    """No history and no way to get it is 'not verified', never 'verified'."""
    root, _shas = _repo(tmp_path)
    clone = tmp_path / "clone"
    _run("clone", "-q", "--depth", "1", f"file://{root}", str(clone), cwd=tmp_path)
    _run("remote", "set-url", "origin", str(tmp_path / "gone"), cwd=clone)

    defects, unresolved = tau.verify_pins(clone)

    assert defects == []
    assert len(unresolved) == 1 and "->" in unresolved[0], (
        "a pin this clone cannot see has to be reported; the old revision skipped here"
    )


def test_path_lookup_reads_trees_so_a_blobless_clone_answers(tmp_path, monkeypatch):
    """No feed bytes for a path check: the blobs are what make this repo large."""
    root, shas = _repo(tmp_path)
    clone = tmp_path / "blobless"
    _run(
        "clone", "-q", "--filter=blob:none", "--no-checkout", f"file://{root}", str(clone),
        cwd=tmp_path,
    )

    monkeypatch.setenv("GIT_NO_LAZY_FETCH", "1")
    assert tau._path_at(shas["first"], FEED, root=clone), "ls-tree answers without the blob"
    assert not tau._path_at(shas["first"], "services/categories/absent.txt", root=clone)


def test_a_detached_pull_request_checkout_still_answers_the_ancestry_question(tmp_path):
    """The CI checkout has no local ``main``, and a correct pin must not red there.

    ``actions/checkout`` on a ``pull_request`` leaves a detached HEAD plus
    ``origin/main``; the first revision compared the pin against the literal name
    ``main``, so ``git merge-base --is-ancestor <sha> main`` failed with "not a
    valid object name" and a correct rollback pin was reported as a defect.
    """
    root, shas = _repo(tmp_path)
    clone = tmp_path / "pr-checkout"
    _run("clone", "-q", f"file://{root}", str(clone), cwd=tmp_path)
    _run("checkout", "-q", "--detach", "origin/main", cwd=clone)
    _run("branch", "-q", "-D", "main", cwd=clone)

    assert tau._published_ref(clone) in ("origin/main", "main"), "resolve through origin"
    defects, unresolved = tau.verify_pins(clone)

    assert (defects, unresolved) == ([], []), (defects, unresolved)
    assert tau._is_ancestor(shas["first"], "origin/main", root=clone)
