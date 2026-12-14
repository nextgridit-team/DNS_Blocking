"""The pack-growth triggers must be measurable, and measured the same way twice.

`PUBLISHING_POLICY.md` states three revisit triggers, one of which is "family.txt
keeps costing more than 5 MiB of pack per daily version for three consecutive
runs". Its printed recipe (`git verify-pack` per-object sizes joined against
`git rev-list --objects --all`) reports each blob's *delta* against whichever base
the repacker chose, so three consecutive daily versions of the same 26.5 MiB file
read 9.13 MiB, 0.01 MiB and 0.00 MiB (#160). `scripts/pack_triggers.py` measures
the growth of `size-pack` across builds instead, on a private clone repacked at
each build.

These tests pin the three things that made the old recipe useless: the number is
per-build growth rather than delta size, the measured commit is the one asked for
(not the local branch that happens to be checked out), and the thresholds the tool
compares against are the figures the policy states.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import pack_triggers  # noqa: E402

POLICY = REPO_ROOT / "PUBLISHING_POLICY.md"
TRIGGERS_PATH = "services/recommended/family.txt"


def run(*args, cwd=None):
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True
    ).stdout


def commit_all(repo: Path, message: str) -> None:
    run("add", "-A", cwd=repo)
    run("commit", "-q", "-m", message, cwd=repo)


@pytest.fixture()
def growing_repo(tmp_path):
    """A tiny repository whose triggered path grows a little on every commit."""
    repo = tmp_path / "repo"
    repo.mkdir()
    run("init", "-q", "-b", "main", cwd=repo)
    run("config", "user.email", "t@example.com", cwd=repo)
    run("config", "user.name", "t", cwd=repo)
    (repo / "README.md").write_text("seed\n")
    commit_all(repo, "seed")
    target = repo / TRIGGERS_PATH
    target.parent.mkdir(parents=True)
    for index in range(4):
        # Every version is incompressible against the last one, so `git gc` cannot
        # hide the growth behind a delta chain: packed growth per commit is real.
        body = [f"0.0.0.0 {os.urandom(24).hex()}.example" for _ in range(20000)]
        target.write_text("\n".join(body) + "\n")
        commit_all(repo, f"Update blocklists - {index}")
    return repo


def test_it_reports_one_row_per_build_and_growth_between_them(growing_repo, capsys):
    code = pack_triggers.main(
        ["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "3"]
    )
    out = capsys.readouterr().out

    assert code == 0
    rows = [line for line in out.splitlines() if line.startswith("  ")]
    assert len(rows) == 3, out
    deltas = [line for line in rows if re.search(r"[+-]\s*[0-9.]+ MiB", line)]
    assert len(deltas) == 2, f"three builds must yield two growth figures: {out}"
    growth = [float(re.search(r"([+-][0-9.]+) MiB", line).group(1)) for line in deltas]
    # Repacking a longer history can find better deltas, so a single step may be
    # negative; the window's mean is what must track (last pack - first pack) / n.
    assert any(value != 0 for value in growth), f"no growth measured: {out}"
    packs = [float(re.search(r"([0-9.]+) MiB", line).group(1)) for line in rows]
    reported = float(re.search(r"mean per build\s+([-0-9.]+) MiB", out).group(1))
    assert reported == pytest.approx((packs[-1] - packs[0]) / (len(packs) - 1), abs=0.16), out
    assert "mean per build" in out and "measured at" in out


def test_the_source_repository_is_only_read(growing_repo):
    before_refs = run("for-each-ref", cwd=growing_repo)
    before_head = run("rev-parse", "HEAD", cwd=growing_repo)

    pack_triggers.main(["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "2"])

    assert run("for-each-ref", cwd=growing_repo) == before_refs, "the tool created a ref"
    assert run("rev-parse", "HEAD", cwd=growing_repo) == before_head, "the tool moved HEAD"
    assert run("status", "--porcelain", cwd=growing_repo) == ""


def test_it_measures_the_commit_asked_for_not_the_checked_out_branch(growing_repo, capsys):
    """The #160 root cause: a local branch pinned behind the commit of interest."""
    head = run("rev-parse", "HEAD", cwd=growing_repo).strip()
    run("update-ref", "refs/remotes/origin/main", head, cwd=growing_repo)
    run("branch", "-f", "pinned", "HEAD~3", cwd=growing_repo)
    run("checkout", "-q", "pinned", cwd=growing_repo)

    pack_triggers.main(
        ["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "2",
         "--commit", "origin/main"],
    )
    out = capsys.readouterr().out

    assert f"measured at {head[:10]}" in out, (
        "--commit origin/main did not measure origin/main; the local branch is pinned "
        f"and must not decide what gets measured. Output: {out}"
    )


def test_the_thresholds_are_the_figures_the_policy_states():
    text = POLICY.read_text(encoding="utf-8")
    section = text[text.index("## Revisit triggers"):]
    section = section[: section.index("\n## ", 1)]

    assert "1.5 GiB" in section
    assert pack_triggers.PACK_TRIGGER_MIB == pytest.approx(1.5 * 1024), (
        "the policy's 1.5 GiB pack trigger and the script's threshold disagree"
    )

    match = re.search(
        r"more\s+than\s+(\d+(?:\.\d+)?)\s+MiB\s+of\s+pack\s+per\s+daily\s+version", section
    )
    assert match, "the policy no longer states a per-version pack figure"
    assert pack_triggers.PER_BUILD_TRIGGER_MIB == pytest.approx(float(match.group(1)))

    assert "40 MiB" in section
    assert pack_triggers.FILE_TRIGGER_MIB == pytest.approx(40.0)


def test_strict_exit_tracks_the_verdict(growing_repo):
    tripped = pack_triggers.main(
        [
            "--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "2",
            "--strict", "--pack-trigger-mib", "0.0001",
        ]
    )
    clear = pack_triggers.main(
        [
            "--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "2",
            "--strict", "--pack-trigger-mib", "100000",
            "--per-build-trigger-mib", "100000", "--file-trigger-mib", "100000",
        ]
    )

    assert tripped == 1
    assert clear == 0


def test_a_path_no_build_has_touched_is_reported_not_guessed(growing_repo, capsys):
    code = pack_triggers.main(["--repo", str(growing_repo), "--path", "no/such.txt"])
    out = capsys.readouterr().out

    assert code == 0
    assert "no commits touch no/such.txt" in out
    assert "mean per build" not in out


def test_the_remeasure_recipe_runs_the_tool_the_trigger_names():
    text = POLICY.read_text(encoding="utf-8")
    recipe = text[text.index("## How to re-measure"):]
    recipe = recipe[: recipe.index("\n## ", 1)]
    trigger = text[text.index("## Revisit triggers"):]
    trigger = trigger[: trigger.index("\n## ", 1)]

    start = trigger.index("- Any generated file trips")
    bullet = trigger[start:]
    bullet = bullet[: bullet.index("\n\n")]
    assert "scripts/pack_triggers.py" in bullet, (
        "the per-version trigger bullet no longer names the command that computes it"
    )
    assert re.search(r"^\s*python3 scripts/pack_triggers\.py", recipe, re.MULTILINE), (
        "the re-measure recipe does not invoke the tool the trigger points at"
    )
    assert "not per-build cost" in recipe, (
        "the verify-pack block must say what those numbers are not"
    )


def test_the_trigger_and_the_tool_track_the_same_file():
    text = POLICY.read_text(encoding="utf-8")
    trigger = text[text.index("## Revisit triggers"):]
    trigger = trigger[: trigger.index("\n## ", 1)]

    assert f"`{pack_triggers.TRACKED_PATH.split('/')[-1]}`" in trigger, (
        "the trigger names a different file than the tool packs by default"
    )
    assert (REPO_ROOT / pack_triggers.TRACKED_PATH).exists(), (
        f"the tool's default path {pack_triggers.TRACKED_PATH} is not in the tree"
    )


def test_the_page_does_not_print_a_per_version_cost_it_cannot_derive():
    text = POLICY.read_text(encoding="utf-8")
    section = text[text.index("### Where the pack actually goes"):]
    section = section[: section.index("\n### ", 1)]

    assert "Cost per daily version" not in section, (
        "the pack table still claims a per-version cost derived from delta sizes"
    )
    assert "Pack bytes reported" in section
    assert re.search(r"is \*\*not\*\* a per-build cost|not what the path costs", section), (
        "the table must state that a reported delta size is not a per-build cost"
    )
    # Every row must have exactly the header's columns, so a per-version figure
    # cannot be smuggled back in as an extra column.
    rows = [line for line in section.splitlines() if line.startswith("|")]
    width = len(rows[0].strip().strip("|").split("|"))
    assert rows[0].strip().strip("|").split("|")[1].strip() == "Pack bytes reported"
    for line in rows:
        assert len(line.strip().strip("|").split("|")) == width, line


def test_it_refuses_a_directory_that_is_not_a_repository(tmp_path, capsys):
    assert pack_triggers.main(["--repo", str(tmp_path)]) == 2
    assert "not a git work tree" in capsys.readouterr().err
