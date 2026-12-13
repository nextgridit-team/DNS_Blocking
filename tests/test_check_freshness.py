"""The freshness gate is the alarm the pipeline never had.

Every scheduled Update run failed from 2026-10-21 to 2026-12-06 with nobody
notified: no badge change, no issue, no notification. These tests pin the gate
that turns a silently ageing output tree into a failed run.
"""

import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_freshness  # noqa: E402


NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)


def write_list(root: Path, relative: str, header: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{header}\n0.0.0.0 example.com\n", encoding="utf-8")
    return path


def test_parses_the_generator_utc_stamp():
    parsed = check_freshness.parse_generated_timestamp("2026-10-21 07:24:52 UTC")
    assert parsed == datetime(2026, 10, 21, 7, 24, 52, tzinfo=timezone.utc)


def test_parses_the_iso_stamp_used_by_active_impersonation():
    parsed = check_freshness.parse_generated_timestamp("2026-10-11T11:45:57.150397+00:00")
    assert parsed is not None
    assert parsed.year == 2026 and parsed.month == 10 and parsed.day == 11


def test_reads_headers_in_every_comment_prefix(tmp_path):
    hosts = write_list(tmp_path, "hosts.txt", "# Generated: 2026-12-05 02:00:00 UTC")
    rpz = write_list(tmp_path, "zone.rpz", "; Generated: 2026-12-04 02:00:00 UTC")
    readme = tmp_path / "README.md"
    readme.write_text("**Generated:** 2026-12-03T02:00:00+00:00\n", encoding="utf-8")

    newest, path = check_freshness.newest_generated(tmp_path)

    assert newest == datetime(2026, 12, 5, 2, 0, tzinfo=timezone.utc)
    assert path == hosts
    assert check_freshness.read_generated_timestamp(rpz) is not None
    assert check_freshness.read_generated_timestamp(readme) is not None


def test_stale_tree_fails_the_gate(tmp_path):
    # The real 2026-10-21 -> 2026-12-06 outage: 46 days, no alarm.
    write_list(tmp_path, "services/lists/malware/threatfox.txt", "# Generated: 2026-10-21 07:24:52 UTC")

    fresh, messages = check_freshness.check_paths([str(tmp_path / "services")], 3, now=NOW)

    assert fresh is False
    assert "46" in messages[0]
    assert "threatfox.txt" in messages[0]


def test_fresh_tree_passes_the_gate(tmp_path):
    write_list(tmp_path, "services/lists/malware/threatfox.txt", "# Generated: 2026-12-06 02:00:00 UTC")

    fresh, messages = check_freshness.check_paths([str(tmp_path / "services")], 3, now=NOW)

    assert fresh is True
    assert "within the 3-day limit" in messages[0]


def test_tree_without_any_generated_header_fails(tmp_path):
    (tmp_path / "services").mkdir()
    (tmp_path / "services" / "notes.txt").write_text("no header here\n", encoding="utf-8")

    fresh, messages = check_freshness.check_paths([str(tmp_path / "services")], 3, now=NOW)

    assert fresh is False
    assert "no 'Generated:' header" in messages[0]


def test_missing_tree_fails(tmp_path):
    fresh, messages = check_freshness.check_paths([str(tmp_path / "absent")], 3, now=NOW)
    assert fresh is False
    assert "does not exist" in messages[0]


def test_cli_exit_codes_and_summary_output(tmp_path, capsys):
    stale = tmp_path / "stale"
    fresh = tmp_path / "fresh"
    write_list(stale, "threatfox.txt", "# Generated: 2026-10-21 07:24:52 UTC")
    write_list(fresh, "threatfox.txt", "# Generated: 2026-12-06 02:00:00 UTC")
    summary = tmp_path / "step-summary.md"

    assert check_freshness.main(["--path", str(stale), "--max-age-days", "3", "--now", "2026-12-06T12:00:00+00:00"]) == 1
    assert check_freshness.main(
        ["--path", str(fresh), "--max-age-days", "3", "--now", "2026-12-06T12:00:00+00:00", "--output", str(summary)]
    ) == 0

    text = summary.read_text(encoding="utf-8")
    assert "## Output freshness" in text
    assert "within the 3-day limit" in text


def test_default_paths_cover_every_scheduled_tree():
    """A tree with a scheduler of its own can stop as quietly as the daily one."""
    assert check_freshness.DEFAULT_PATHS == tuple(check_freshness.TREE_OWNERS)
    assert set(check_freshness.DEFAULT_PATHS) == {
        "services",
        "security",
        "rpz",
        "hardening/lists",
        "hardening/active_impersonation",
    }


def test_each_tree_names_the_workflow_that_writes_it():
    owners = check_freshness.TREE_OWNERS
    assert owners["hardening/lists"] == ".github/workflows/update_twisted.yml"
    assert (
        owners["hardening/active_impersonation"]
        == ".github/workflows/update_active_impersonation.yml"
    )
    assert set(owners.values()) == {
        ".github/workflows/update.yml",
        ".github/workflows/update_twisted.yml",
        ".github/workflows/update_active_impersonation.yml",
    }


def test_a_stopped_scheduler_fails_and_names_the_job_to_look_at(tmp_path, monkeypatch):
    write_list(tmp_path, "services/recommended/home_safe.txt", "# Generated: 2026-12-06 02:00:00 UTC")
    write_list(
        tmp_path,
        "hardening/lists/brand_impersonation/alpha.txt",
        "# Generated: 2026-11-20 02:00:00 UTC",
    )

    monkeypatch.chdir(tmp_path)
    fresh, messages = check_freshness.check_paths(["services", "hardening/lists"], 3.0, NOW)

    assert fresh is False
    stale = [message for message in messages if "older than" in message]
    assert len(stale) == 1 and "hardening/lists" in stale[0]
    assert ".github/workflows/update_twisted.yml" in stale[0]


def test_one_quarantined_file_does_not_fail_a_live_tree(tmp_path, monkeypatch):
    """amazon.txt has been frozen for 184 days by max_variants_per_seed (#61).

    The gate asks whether the *scheduler* still writes, so a live tree with one
    deliberately-held file stays green; per-feed staleness is the inventory's
    and the feed-status page's job, not a daily red run's.
    """
    write_list(
        tmp_path,
        "hardening/lists/brand_impersonation/amazon.txt",
        "# Generated: 2026-06-07 07:58:35 UTC",
    )
    write_list(
        tmp_path,
        "hardening/lists/brand_impersonation/zoom.txt",
        "# Generated: 2026-12-05 20:00:00 UTC",
    )

    monkeypatch.chdir(tmp_path)
    fresh, messages = check_freshness.check_paths(["hardening/lists"], 3.0, NOW)

    assert fresh is True
    assert "zoom.txt" in messages[0]


def workflow_text(name: str) -> str:
    return (REPO_ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")


def freshness_step(name: str, step: str) -> str:
    """The one step that runs the gate, whitespace-collapsed so a folded block reads as one line."""
    text = workflow_text(name)
    start = text.index(f"- name: {step}")
    end = text.find("- name: ", start + 1)
    body = text[start:] if end == -1 else text[start:end]
    return " ".join(body.split())


def test_the_publish_job_gates_only_the_trees_it_just_wrote():
    step = freshness_step("update.yml", "Verify outputs are fresh")
    assert "--max-age-days 1" in step
    assert step.count("--path ") == 3
    # The step's comment explains why the hardening trees are absent; the
    # command must not contradict it.
    assert "--path hardening" not in step


def test_the_freshness_monitor_covers_every_scheduled_tree():
    """The monitor is the only thing watching the two hardening schedulers."""
    step = freshness_step("freshness.yml", "Fail when published outputs go stale")
    assert "check_freshness.py" in step
    assert "--path" not in step, "the monitor must use the defaults, i.e. all five trees"


# --- issue #71: the gate must be able to answer for the *published* tree, and
# --- must not let a behind checkout pass itself off as a dead publisher.

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Freshness Test",
    "GIT_AUTHOR_EMAIL": "freshness@example.invalid",
    "GIT_COMMITTER_NAME": "Freshness Test",
    "GIT_COMMITTER_EMAIL": "freshness@example.invalid",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
}


def git(repo: Path, *arguments: str) -> str:
    done = subprocess.run(
        ["git", *arguments],
        cwd=str(repo),
        capture_output=True,
        text=True,
        env={**os.environ, **GIT_ENV},
        check=True,
    )
    return done.stdout.strip()


def commit_lists(repo: Path, stamp: str, name: str = "services/lists/demo.txt") -> str:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# Generated: {stamp}\n0.0.0.0 example.com\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", f"lists at {stamp}")
    return git(repo, "rev-parse", "HEAD")


def init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "initial")
    return repo


def test_ref_mode_reads_the_headers_inside_a_revision(tmp_path):
    repo = init_repo(tmp_path)
    old = commit_lists(repo, "2026-11-01 02:00:00 UTC")
    new = commit_lists(repo, "2026-12-05 02:00:00 UTC")

    fresh_at_new, messages = check_freshness.check_paths(
        ["services"], 3.0, NOW, ref="HEAD", cwd=repo
    )
    fresh_at_old, old_messages = check_freshness.check_paths(
        ["services"], 3.0, NOW, ref=old[:12], cwd=repo
    )

    assert fresh_at_new is True
    # The stamp is attributed to the revision it was read from, not to a path on
    # disk: "services/lists/demo.txt" alone would pass on a working-tree read.
    assert any("HEAD:services/lists/demo.txt" in m for m in messages), messages
    assert fresh_at_old is False
    # The failure names the revision it was asked about, not a path on disk.
    assert any(old[:12] in m for m in old_messages)
    assert "2026-11-01T02:00:00" in old_messages[0]


def test_ref_mode_fails_when_the_revision_has_no_headers(tmp_path):
    repo = init_repo(tmp_path)
    # The tree exists in the revision but carries no stamp.
    (repo / "services").mkdir()
    (repo / "services" / "lists.txt").write_text("0.0.0.0 example.com\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "trees without a stamp")

    fresh, messages = check_freshness.check_paths(["services"], 3.0, NOW, ref="HEAD", cwd=repo)
    assert fresh is False
    assert "HEAD:services: no 'Generated:' header found" in messages[0]


def test_ref_mode_fails_when_the_tree_is_absent_from_the_revision(tmp_path):
    repo = init_repo(tmp_path)
    commit_lists(repo, "2026-12-05 02:00:00 UTC")

    fresh, messages = check_freshness.check_paths(["rpz"], 3.0, NOW, ref="HEAD", cwd=repo)
    assert fresh is False
    assert messages == ["HEAD:rpz: path does not exist"]


def test_ref_mode_judges_every_tree_instead_of_the_newest_one(tmp_path):
    """One fresh tree must not hide a stopped publisher on another (issue #71)."""
    repo = init_repo(tmp_path)
    commit_lists(repo, "2026-11-01 02:00:00 UTC", name="services/lists/demo.txt")
    # Only the security tree is republished; services freezes at the old stamp.
    commit_lists(repo, "2026-12-05 02:00:00 UTC", name="security/lists/demo.txt")

    fresh, messages = check_freshness.check_paths(
        ["services", "security"], 3.0, NOW, ref="HEAD", cwd=repo
    )

    assert fresh is False
    assert len(messages) == 2, messages
    stale = [m for m in messages if "older than the 3-day limit" in m]
    assert len(stale) == 1 and "services/lists/demo.txt" in stale[0], messages
    assert any("security/lists/demo.txt" in m and "within the 3-day limit" in m for m in messages)
    # Every message is attributed to the revision under test.
    assert all(m.startswith("HEAD:") for m in messages), messages


def test_the_failure_banner_does_not_claim_an_age_it_never_measured(tmp_path, capsys, monkeypatch):
    repo = init_repo(tmp_path)
    monkeypatch.chdir(repo)

    code = check_freshness.main(["--path", "rpz", "--ref", "HEAD", "--now", NOW.isoformat()])

    assert code == 1
    err = capsys.readouterr().err
    assert "older than" not in err, err
    assert "no usable 'Generated:' header" in err, err


def test_ref_mode_reports_an_unknown_revision_instead_of_tracing_back(tmp_path):
    repo = init_repo(tmp_path)
    fresh, messages = check_freshness.check_paths(
        ["services"], 3.0, NOW, ref="origin/nope", cwd=repo
    )
    assert fresh is False
    assert "cannot read headers" in messages[0] and "origin/nope" in messages[0]


def behind_repo(tmp_path: Path) -> Path:
    """A clone whose origin/main is one commit ahead of HEAD (issue #71's shape)."""
    origin = tmp_path / "origin.git"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(origin))
    repo = tmp_path / "clone"
    git(tmp_path, "clone", "-q", str(origin), str(repo))
    commit_lists(repo, "2026-12-05 02:00:00 UTC")
    git(repo, "push", "-q", "-u", "origin", "main")
    # A publish lands upstream; this checkout does not have it.
    commit_lists(repo, "2026-12-06 02:00:00 UTC")
    git(repo, "push", "-q", "origin", "main")
    git(repo, "reset", "-q", "--hard", "HEAD~1")
    return repo


def test_a_behind_checkout_says_so_instead_of_looking_like_a_dead_publisher(tmp_path):
    repo = behind_repo(tmp_path)
    note = check_freshness.checkout_behind(repo)
    assert note is not None
    assert "1 commit behind" in note
    assert "--ref" in note


def test_an_up_to_date_checkout_has_no_warning(tmp_path):
    repo = behind_repo(tmp_path)
    git(repo, "pull", "-q", "--ff-only", "origin", "main")
    assert check_freshness.checkout_behind(repo) is None


def test_the_warning_compares_against_the_published_branch_not_the_feature_upstream(tmp_path):
    """A feature branch is up to date with itself and still behind the release."""
    repo = behind_repo(tmp_path)
    git(repo, "checkout", "-q", "-b", "feature")
    git(repo, "push", "-q", "-u", "origin", "feature")
    note = check_freshness.checkout_behind(repo)
    assert note is not None, "upstream of a feature branch is not the published tree"
    assert "origin/main" in note


def test_cli_ref_mode_passes_and_names_the_revision(tmp_path, capsys, monkeypatch):
    repo = init_repo(tmp_path)
    commit_lists(repo, "2026-12-05 02:00:00 UTC")
    summary = tmp_path / "summary.md"
    # The CLI answers for the repository it is run in, so run it in this one.
    monkeypatch.chdir(repo)

    code = check_freshness.main(
        ["--path", "services", "--ref", "HEAD", "--now", NOW.isoformat(), "--output", str(summary)]
    )

    assert code == 0
    assert "HEAD:services/lists/demo.txt" in capsys.readouterr().out
    assert "within the 3-day limit" in summary.read_text(encoding="utf-8")


def test_the_summary_does_not_label_the_warning_as_a_pass(tmp_path):
    rendered = check_freshness.render_summary(
        True, ["warning: this checkout is 4 commits behind origin/main"], 3.0
    )
    assert "- warning: this checkout" in rendered
    assert "OK: warning:" not in rendered
