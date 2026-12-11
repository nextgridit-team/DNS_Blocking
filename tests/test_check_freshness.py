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
    assert check_freshness.DEFAULT_PATHS == (
        "services",
        "security",
        "rpz",
        "hardening/lists",
        "hardening/active_impersonation",
    )


def test_default_paths_exclude_trees_that_carry_no_stamp():
    # tunneling/ ships 7,000+ curated files with no Generated: header; adding it
    # would fail the gate forever.
    assert not any("tunneling" in path for path in check_freshness.DEFAULT_PATHS)


def test_every_default_tree_exists_and_is_stamped_in_this_repo():
    for relative in check_freshness.DEFAULT_PATHS:
        root = REPO_ROOT / relative
        assert root.is_dir(), f"{relative} is in DEFAULT_PATHS but is not shipped"
        newest, _path = check_freshness.newest_generated(root)
        assert newest is not None, f"{relative} is monitored but carries no 'Generated:' header"


def test_broken_twisted_run_is_not_masked_by_the_daily_active_impersonation_stamp(tmp_path):
    # update_twisted.yml runs Sun/Tue/Thu/Sat; update_active_impersonation.yml runs
    # daily. Checking the parent `hardening/` takes the newest stamp in either
    # tree, so eight days of dead twisted runs hid behind a stamp from this morning.
    write_list(tmp_path, "hardening/lists/brand_impersonation/adobe.txt", "# Generated: 2026-11-28 04:00:00 UTC")
    write_list(
        tmp_path,
        "hardening/active_impersonation/README.md",
        "**Generated:** 2026-12-06T05:30:00+00:00",
    )

    fresh_masked, _ = check_freshness.check_paths([str(tmp_path / "hardening")], 3, now=NOW)
    fresh_leaf, messages = check_freshness.check_paths(
        [str(tmp_path / "hardening/lists"), str(tmp_path / "hardening/active_impersonation")],
        3,
        now=NOW,
    )

    assert fresh_masked is True, "the parent tree is fresh only because of the daily stamp"
    assert fresh_leaf is False
    assert "adobe.txt" in messages[0]
    assert "within the 3-day limit" in messages[1]


def test_summary_labels_each_tree_separately(tmp_path):
    stale = tmp_path / "stale"
    fresh = tmp_path / "fresh"
    write_list(stale, "threatfox.txt", "# Generated: 2026-10-21 07:24:52 UTC")
    write_list(fresh, "adobe.txt", "# Generated: 2026-12-06 02:00:00 UTC")

    ok, messages = check_freshness.check_paths(
        [str(stale), str(fresh)], 3, now=NOW, detailed=True
    )
    summary = check_freshness.render_summary(ok, messages, 3)

    stale_lines = [line for line in summary.splitlines() if line.startswith("- STALE:")]
    ok_lines = [line for line in summary.splitlines() if line.startswith("- OK:")]
    assert ok is False
    assert len(stale_lines) == 1 and "threatfox.txt" in stale_lines[0]
    assert len(ok_lines) == 1 and "adobe.txt" in ok_lines[0]
