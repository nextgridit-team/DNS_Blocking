"""The tunneling README's table is a promise: both of its columns must resolve.

`tunneling/README.md` is generated from inside `tunneling/`, but its File column repeated
that directory name (`tunneling/proxy/x.txt`), so every one of the 7,180 links resolved to
`tunneling/tunneling/…` and 404'd on GitHub. Its Raw column carried a template default
(`YOUR_USERNAME/YOUR_REPO`) because the build that produced the committed file did not run
inside GitHub Actions, where `GITHUB_REPOSITORY` is set.

Both are checked here from the committed README, and the generator is exercised too, so a
re-run cannot reintroduce either without a red test.

What "the Raw URL resolves" means has to follow the publisher's order of operations: the
daily run regenerates this tree, runs the tests, and only then commits. A provider list
written by *this* run is therefore on disk but not yet in the index when the suite runs —
requiring a tracked path turned the build red the first day upstream added sources (run
49194302145, 11 new files, nothing published). The promise is narrower and checkable: the
URL names a file that exists, and that file is either tracked now or inside a path the
workflow stages before it pushes.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "tunneling" / "README.md"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "update.yml"
REPO = "nextgridit-team/DNS_Blocking"
RAW_PREFIX = f"https://raw.githubusercontent.com/{REPO}/main/"

sys.path.insert(0, str(REPO_ROOT / "scripts"))


def generated_section() -> str:
    text = README.read_text(encoding="utf-8")
    start = text.index("<!-- START:tunneling -->")
    end = text.index("<!-- END:tunneling -->") + len("<!-- END:tunneling -->")
    return text[start:end]


def row_links(section: str) -> list:
    """(file_link, raw_url) for every table row in the generated section."""
    rows = []
    for line in section.splitlines():
        if not line.startswith("| ") or line.startswith("| List") or line.startswith("|---"):
            continue
        links = re.findall(r"\[[^\]]+\]\(([^)]+)\)", line)
        if len(links) != 2:
            continue
        rows.append((links[0], links[1]))
    return rows


def resolve(from_file: Path, target: str) -> Path:
    return (from_file.parent / target).resolve()


def tracked_files() -> set:
    out = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "tunneling"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return set(out)


def staged_paths(workflow: Path = WORKFLOW) -> list:
    """The paths `git add` names before the publisher pushes."""
    match = re.search(r"git add ([^\n]+)", workflow.read_text(encoding="utf-8"))
    assert match, "update.yml no longer stages anything with `git add`"
    return match.group(1).split()


def test_every_file_link_resolves_from_the_readme_it_sits_in():
    rows = row_links(generated_section())
    assert rows, "the generated section has no table rows"
    broken = [
        (link, str(resolve(README, link).relative_to(REPO_ROOT)))
        for link, _ in rows
        if not resolve(README, link).is_file()
    ]
    assert not broken, f"{len(broken)} of {len(rows)} File links do not resolve from tunneling/README.md, e.g. {broken[:3]}"


def test_every_raw_url_names_this_repository_and_a_path_the_run_publishes():
    rows = row_links(generated_section())
    tracked = tracked_files()
    staged = [p.rstrip("/") for p in staged_paths()]
    bad = []
    for _, url in rows:
        if not url.startswith(RAW_PREFIX):
            bad.append((url, "not this repository"))
            continue
        path = url[len(RAW_PREFIX):]
        if not (REPO_ROOT / path).is_file():
            bad.append((url, "no such file in the tree"))
        elif path in tracked:
            continue
        elif any(path == prefix or path.startswith(prefix + "/") for prefix in staged):
            continue  # written by this run, staged by the step that pushes it
        else:
            bad.append((url, "neither tracked nor staged by update.yml"))
    assert not bad, f"{len(bad)} Raw URLs name a path the publisher will not publish, e.g. {bad[:3]}"


def test_the_workflow_still_stages_the_tree_this_table_describes():
    """The rule above is only honest while the publisher commits what it regenerates."""
    staged = [p.rstrip("/") for p in staged_paths()]
    assert any(p == "tunneling" or p.startswith("tunneling/") for p in staged), (
        "update.yml no longer stages tunneling/, so this README advertises paths the daily "
        f"run leaves uncommitted: {staged}"
    )


def test_the_generator_emits_the_same_links_whatever_the_build_environment(monkeypatch, tmp_path):
    """`GITHUB_REPOSITORY` may be unset — the committed README is built that way."""
    import tunneling  # noqa: PLC0415  (after sys.path is set)

    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    monkeypatch.chdir(REPO_ROOT)  # TUNNELING_DIR is relative to the repo root

    section = tunneling.build_readme_section("2026-01-01 00:00 UTC")
    assert "YOUR_USERNAME" not in section
    assert "](tunneling/" not in section

    for link, url in row_links(section):
        assert resolve(README, link).is_file(), link
        assert url.startswith(RAW_PREFIX), url
