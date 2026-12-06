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


def test_default_paths_are_the_published_trees():
    assert check_freshness.DEFAULT_PATHS == ("services", "security", "rpz")
