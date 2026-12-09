"""The freshness gate is the alarm the pipeline never had.

Every scheduled Update run failed from 2026-10-21 to 2026-12-06 with nobody
notified: no badge change, no issue, no notification. These tests pin the gate
that turns a silently ageing output tree into a failed run.
"""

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
