"""The pack-growth triggers must be measurable, and measured the same way twice.

`PUBLISHING_POLICY.md` states three revisit triggers, one of which is "family.txt
keeps costing more than 5 MiB of pack per daily version for three consecutive
runs". Its printed recipe answered that with `git verify-pack` on the clone's own
pack, which reports delta sizes against a repacker-chosen base: three consecutive
versions of the same 26.5 MiB file read 9.13 MiB, 0.01 MiB and 0.00 MiB (#160).

`scripts/pack_triggers.py` builds the pack it measures — a fresh, delta-recomputed
pack of the commit — so the numbers describe the history rather than the clone's
repack history. These tests pin the properties that make that difference real:
the same commit packs to the same figures in two clones with different pack
layouts, the figures come from the pack just built, and the thresholds compared
against are the figures the policy states.
"""

from __future__ import annotations

import argparse
import random
import re
import shutil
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


def build_repo(path: Path, versions: int = 3) -> Path:
    """A repository whose triggered path churns a little per commit.

    The versions are similar enough that the packer deltifies them, which is what
    makes the difference between reusing stored deltas and recomputing them
    observable — and it is how the real `family.txt` behaves.
    """
    rng = random.Random(160160)
    path.mkdir(parents=True)
    run("init", "-q", "-b", "main", cwd=path)
    run("config", "user.email", "t@example.com", cwd=path)
    run("config", "user.name", "t", cwd=path)
    (path / "README.md").write_text("seed\n")
    commit_all(path, "seed")
    target = path / TRIGGERS_PATH
    target.parent.mkdir(parents=True)
    lines = [f"0.0.0.0 {rng.getrandbits(48):012x}.host{i}.example" for i in range(20000)]
    for index in range(versions):
        for line in rng.sample(range(len(lines)), 200):
            lines[line] = f"0.0.0.0 {rng.getrandbits(48):012x}.host{line}.example"
        block = lines[:50]
        rng.shuffle(block)
        lines[:50] = block
        target.write_text("\n".join(lines) + "\n")
        commit_all(path, f"Update blocklists - {index}")
    run("gc", "--quiet", "--prune=now", cwd=path)
    return path


@pytest.fixture()
def growing_repo(tmp_path):
    return build_repo(tmp_path / "repo")


def test_it_reports_one_row_per_version_and_their_mean(growing_repo, capsys):
    code = pack_triggers.main(
        ["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "3"]
    )
    out = capsys.readouterr().out

    assert code == 0
    rows = [line for line in out.splitlines() if re.search(r"MiB stored$", line)]
    assert len(rows) == 3, out
    sizes = [float(re.search(r"([0-9.]+) MiB stored", line).group(1)) for line in rows]
    reported = float(re.search(r"mean per version\s+([0-9.]+) MiB", out).group(1))
    assert reported == pytest.approx(sum(sizes) / len(sizes), abs=0.06), out
    assert "measured at " in out


def test_the_figures_do_not_depend_on_the_clone_s_pack_layout(growing_repo, tmp_path, capsys):
    """The reviewer's finding: reuse-delta made one commit pack to 931/991/1094 MB.

    Two repositories holding the same commits but packed differently — one with
    every object loose, one aggressively repacked — must report identical figures,
    because the tool builds its own pack with ``--no-reuse-delta``.
    """
    loose = tmp_path / "loose"
    subprocess.run(["git", "clone", "--quiet", "--no-hardlinks", str(growing_repo), str(loose)],
                   check=True, capture_output=True)
    tight = tmp_path / "tight"
    subprocess.run(["git", "clone", "--quiet", "--no-hardlinks", str(growing_repo), str(tight)],
                   check=True, capture_output=True)
    # The two clones end up with genuinely different stored delta chains: one
    # repacked with a minimal window, one with a wide one. If the tool reused the
    # deltas it found, it would report a different figure in each.
    run("repack", "-q", "-a", "-d", "-f", "--window=1", "--depth=1", cwd=tight)
    run("repack", "-q", "-a", "-d", "-f", "--window=250", "--depth=50", cwd=loose)
    def packed_bytes(repo):
        return re.search(r"size-pack: (\d+)", run("count-objects", "-v", cwd=repo)).group(1)

    assert packed_bytes(loose) != packed_bytes(tight), (
        "the two clones ended up packed identically, so this test proves nothing"
    )

    pack_triggers.main(["--repo", str(loose), "--path", TRIGGERS_PATH, "--builds", "3"])
    loose_out = capsys.readouterr().out
    pack_triggers.main(["--repo", str(tight), "--path", TRIGGERS_PATH, "--builds", "3"])
    tight_out = capsys.readouterr().out

    assert loose_out == tight_out, (
        "the same commit reported different figures in two clone layouts:\n"
        f"{loose_out}\n---\n{tight_out}"
    )


def test_the_reported_sizes_come_from_the_pack_the_tool_built(growing_repo, capsys):
    """Not from whatever pack the clone holds: verify against the tool's own pack."""
    code = pack_triggers.main(
        ["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "3",
         "--keep-pack"]
    )
    captured = capsys.readouterr()
    assert code == 0
    directory = Path(re.search(r"pack kept in (\S+)", captured.err).group(1))
    try:
        assert not str(directory).startswith(str(growing_repo)), (
            "the measured pack was written inside the repository under test"
        )
        index = next(directory.glob("pack-*.idx"))
        stored = {}
        for line in run("verify-pack", "-v", str(index)).splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[1] == "blob":
                stored[fields[0]] = int(fields[3])
        assert stored, "the tool's pack holds no blobs"
        reported = re.findall(r"([0-9a-f]{10}) +([0-9.]+) MiB stored", captured.out)
        assert len(reported) == 3, captured.out
        for commit, size in reported:
            blob = run("rev-parse", f"{commit}:{TRIGGERS_PATH}", cwd=growing_repo).strip()
            # `commit` is abbreviated in the report; the blob is what must match.
            assert abs(float(size) - stored[blob] / pack_triggers.MIB) < 0.06, (
                f"{commit}: reported {size} MiB, the tool's own pack stores "
                f"{stored[blob] / pack_triggers.MIB:.2f} MiB"
            )
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_the_measured_pack_recomputes_its_deltas_on_one_thread():
    """The two settings that make the number a property of the commit.

    Measured at #160 on this repository: with stored deltas to reuse, one commit
    packed to 931.7 MB in a long-lived local clone and 991.4 MB in a fresh one;
    recomputing them gives 269.9 / 271.0 MB. Multi-threaded packing gives those
    269.9 / 271.0 while one thread gives 254.8 / 254.4 — so threads move the
    figure too and must be pinned. A synthetic repository cannot show either
    difference (its stored deltas match what a fresh search finds), which is why
    this test checks the settings rather than a number.
    """
    assert "--no-reuse-delta" in pack_triggers.PACK_ARGS
    assert "--stdout" not in pack_triggers.PACK_ARGS
    assert pack_triggers.PACK_CONFIG == ("-c", "pack.threads=1")


def test_the_source_repository_is_only_read(growing_repo):
    before = (run("for-each-ref", cwd=growing_repo), run("rev-parse", "HEAD", cwd=growing_repo),
              run("status", "--porcelain", cwd=growing_repo))

    pack_triggers.main(["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "2"])

    after = (run("for-each-ref", cwd=growing_repo), run("rev-parse", "HEAD", cwd=growing_repo),
             run("status", "--porcelain", cwd=growing_repo))
    assert after == before


def test_it_measures_the_commit_asked_for_not_the_checked_out_branch(growing_repo, capsys):
    head = run("rev-parse", "HEAD", cwd=growing_repo).strip()
    run("update-ref", "refs/remotes/origin/main", head, cwd=growing_repo)
    run("branch", "-f", "pinned", "HEAD~2", cwd=growing_repo)
    run("checkout", "-q", "pinned", cwd=growing_repo)

    pack_triggers.main(
        ["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "3",
         "--commit", "origin/main"],
    )
    out = capsys.readouterr().out

    assert f"measured at {head[:10]}" in out, (
        "a pinned local branch decided what was measured instead of --commit: " + out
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
    assert pack_triggers.PER_VERSION_TRIGGER_MIB == pytest.approx(float(match.group(1)))

    assert "40 MiB" in section
    assert pack_triggers.FILE_TRIGGER_MIB == pytest.approx(40.0)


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
    rows = [line for line in section.splitlines() if line.startswith("|")]
    width = len(rows[0].strip().strip("|").split("|"))
    assert rows[0].strip().strip("|").split("|")[1].strip() == "Pack bytes reported"
    for line in rows:
        assert len(line.strip().strip("|").split("|")) == width, line


def test_the_example_output_states_the_thresholds_the_tool_uses():
    """The docstring's sample report is a claim about three constants."""
    doc = pack_triggers.__doc__ or ""
    assert "Measured on ``origin/main``" in doc, "the example must name the revision it came from"
    assert f"trigger {pack_triggers.PACK_TRIGGER_MIB:.1f} MiB" in doc
    assert f"trigger {pack_triggers.PER_VERSION_TRIGGER_MIB:.1f} MiB" in doc
    assert f"trigger {pack_triggers.FILE_TRIGGER_MIB:.1f} MiB" in doc
    assert re.search(r"^\s+measured at [0-9a-f]{10}$", doc, re.MULTILINE), (
        "the example must name the revision it was measured at"
    )


def test_strict_exit_tracks_the_verdict(growing_repo):
    tripped = pack_triggers.main(
        ["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "3",
         "--strict", "--pack-trigger-mib", "0.0001"]
    )
    clear = pack_triggers.main(
        ["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "3",
         "--strict", "--pack-trigger-mib", "100000", "--per-version-trigger-mib", "100000",
         "--file-trigger-mib", "100000"]
    )

    assert tripped == 1
    assert clear == 0


def _report(size_pack_mib, packs, total_mib=200.0, pack_trigger=1536.0):
    args = argparse.Namespace(
        repo=Path("."), path=TRIGGERS_PATH, pack_trigger_mib=pack_trigger,
        per_version_trigger_mib=5.0, file_trigger_mib=40.0,
    )
    measured = {
        "head": "cd6d3a43a7945393858d91a8d2d485e7da9f421e",
        "total": int(total_mib * pack_triggers.MIB),
        "size_pack": int(size_pack_mib * pack_triggers.MIB),
        "packs": packs,
        "largest": ("services/recommended/aggressive.txt", 26 * pack_triggers.MIB),
        "versions": [],
    }
    return pack_triggers.build_report(args, measured)


def test_the_size_trigger_reads_size_pack_and_not_the_fresh_pack():
    """The bullet names `git count-objects -vH`; the fresh pack is a different number."""
    report, tripped = _report(size_pack_mib=1600.0, packs=1, total_mib=243.0)
    assert "size-pack 1600.0 MiB > 1536.0 MiB" in tripped, report

    report, tripped = _report(size_pack_mib=200.0, packs=1, total_mib=1700.0)
    assert tripped == [], f"a large fresh pack tripped a trigger about size-pack: {report}"


def test_a_multi_pack_repository_is_told_it_cannot_answer_the_size_trigger():
    report, tripped = _report(size_pack_mib=1883.2, packs=15)
    assert tripped == [], report
    assert "not evaluated" in report and "15 packs" in report
    assert "not comparable to the trigger" in report


def test_a_per_version_cost_over_the_trigger_trips(growing_repo):
    code = pack_triggers.main(
        ["--repo", str(growing_repo), "--path", TRIGGERS_PATH, "--builds", "3",
         "--strict", "--per-version-trigger-mib", "0.000001"]
    )
    assert code == 1


def test_a_path_no_build_has_touched_is_reported_not_guessed(growing_repo, capsys):
    code = pack_triggers.main(["--repo", str(growing_repo), "--path", "no/such.txt"])
    out = capsys.readouterr().out

    assert code == 0
    assert "no builds of no/such.txt contain it" in out
    assert "mean per version" not in out


def test_it_refuses_a_directory_that_is_not_a_repository(tmp_path, capsys):
    assert pack_triggers.main(["--repo", str(tmp_path)]) == 2
    assert "not a git work tree" in capsys.readouterr().err
