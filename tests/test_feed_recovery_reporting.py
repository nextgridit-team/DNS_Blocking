"""Offline fixtures for the recovery a retained feed reports when it comes back.

``feed_inventory.py`` already drops a feed back to ``published`` when its upstream
answers again, and ``test_feed_inventory.py`` pins that. What it never recorded is
*that the recovery happened at all*: after the run, the row carried no trace of
the outage, so a feed frozen for fifty days and a feed that never missed a fetch
produced identical rows. These cases pin the window instead, entirely from
synthesised feeds, quality reports and previous inventories.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import feed_inventory  # noqa: E402


NOW = datetime(2026, 12, 9, 1, 55, tzinfo=timezone.utc)
RELATIVE = "services/lists/security/optional.txt"
OUTAGE = {
    "service": "optional",
    "url": "https://feeds.example.invalid/optional.txt",
    "reason": "HTTP 410 Client Error: Gone",
}


def write_feed(root: Path, *, generated: datetime, domains) -> Path:
    path = root / RELATIVE
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Title: synthetic fixture",
        f"# Generated: {generated.strftime('%Y-%m-%d %H:%M:%S')} UTC",
        "# Format: Hosts file (0.0.0.0 domain.com) - blocks the domain, not its subdomains",
        "",
    ]
    lines.extend(f"0.0.0.0 {domain}" for domain in domains)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def report(count: int, *, outage: bool, generated_at: str = "2026-12-09T01:50:00+00:00") -> dict:
    return {
        "generated_at": generated_at,
        "profile": "services",
        "status": "passed",
        "unavailable_sources": [dict(OUTAGE)] if outage else [],
        "summary": {"files_checked": 1, "issues": 0, "total_domains": count},
        "files": [
            {
                "path": RELATIVE,
                "profile": "services",
                "kind": "service",
                "group": "security",
                "service": "optional",
                "domain_count": count,
                "baseline_count": count,
                "delta_pct": 0.0,
            }
        ],
        "issues": [],
    }


def build(root, reports, *, previous=None):
    payload = feed_inventory.build_inventory(
        reports,
        root=root,
        previous=previous,
        now=NOW,
        max_age_days=1.0,
        required_by_service={"optional": False},
    )
    return payload, {row["path"]: row for row in payload["feeds"]}[RELATIVE]


def test_a_recovered_feed_reports_the_window_it_was_down(tmp_path):
    """The run that proves the recovery is the only run that can measure it."""
    write_feed(tmp_path, generated=datetime(2026, 12, 6, 1, 50), domains=["frozen.invalid"])
    retained_payload, retained = build(tmp_path, [report(1, outage=True)])
    assert retained["status"] == "retained"
    assert retained["retained_since"] == "2026-12-06 01:50:00 UTC"

    write_feed(
        tmp_path,
        generated=datetime(2026, 12, 9, 1, 46),
        domains=["frozen.invalid", "fresh.invalid"],
    )
    _, recovered = build(tmp_path, [report(2, outage=False)], previous=retained_payload)

    assert recovered["status"] == "published"
    # The window is measured between the row's own stamps, not this run's clock.
    assert recovered["recovered_at"] == "2026-12-09 01:46:00 UTC"
    assert recovered["outage_started_at"] == "2026-12-06 01:50:00 UTC"
    assert recovered["outage_days"] == pytest.approx(3.0, abs=0.01)
    # The retention fields still belong to the outage, not to the healthy row.
    assert "retained_since" not in recovered
    assert "retained_reason" not in recovered


def test_the_recovery_survives_later_runs_unchanged(tmp_path):
    """Reading the inventory a week later must not lose the outage."""
    write_feed(tmp_path, generated=datetime(2026, 12, 6, 1, 50), domains=["frozen.invalid"])
    retained_payload, _ = build(tmp_path, [report(1, outage=True)])
    write_feed(
        tmp_path,
        generated=datetime(2026, 12, 9, 1, 46),
        domains=["frozen.invalid", "fresh.invalid"],
    )
    recovered_payload, recovered = build(
        tmp_path, [report(2, outage=False)], previous=retained_payload
    )

    # A later publish that changed nothing: same bytes, so nothing was refetched.
    later_payload, later = build(
        tmp_path, [report(2, outage=False)], previous=recovered_payload
    )
    for field in ("recovered_at", "outage_started_at", "outage_days"):
        assert later[field] == recovered[field]
    assert later["retrieved_at"] == recovered["retrieved_at"]
    assert later["status"] == "published"

    # And they are still there when the next publish does carry new bytes.
    write_feed(
        tmp_path,
        generated=datetime(2026, 12, 10, 1, 46),
        domains=["frozen.invalid", "fresh.invalid", "newer.invalid"],
    )
    _, newest = build(
        tmp_path,
        [report(3, outage=False, generated_at="2026-12-10T01:46:00+00:00")],
        previous=later_payload,
    )
    assert newest["recovered_at"] == recovered["recovered_at"]
    assert newest["outage_started_at"] == recovered["outage_started_at"]
    assert newest["outage_days"] == recovered["outage_days"]
    assert newest["retrieved_at"] == "2026-12-10 01:46:00 UTC"


def test_a_second_outage_is_not_dated_to_the_first_one(tmp_path):
    """A finished outage must not make the next one look older than it is."""
    write_feed(tmp_path, generated=datetime(2026, 12, 6, 1, 50), domains=["frozen.invalid"])
    first_payload, _ = build(tmp_path, [report(1, outage=True)])
    write_feed(
        tmp_path,
        generated=datetime(2026, 12, 9, 1, 46),
        domains=["frozen.invalid", "fresh.invalid"],
    )
    recovered_payload, recovered = build(
        tmp_path, [report(2, outage=False)], previous=first_payload
    )

    # The provider goes down again, on the bytes it served on 2026-12-09.
    again_payload, retained_again = build(
        tmp_path, [report(2, outage=True)], previous=recovered_payload
    )

    assert retained_again["status"] == "retained"
    assert retained_again["retained_since"] == recovered["retrieved_at"]
    assert retained_again["retained_since"] != first_payload["feeds"][0]["retained_since"]
    assert "recovered_at" not in retained_again
    assert again_payload["summary"]["retained"] == 1


def test_a_feed_with_no_outage_history_reports_none(tmp_path):
    """No invented history: a healthy feed never claims to have recovered."""
    write_feed(tmp_path, generated=datetime(2026, 12, 8, 1, 50), domains=["old.invalid"])
    first_payload, first = build(tmp_path, [report(1, outage=False)])
    assert first["status"] == "published"

    write_feed(
        tmp_path,
        generated=datetime(2026, 12, 9, 1, 46),
        domains=["old.invalid", "new.invalid"],
    )
    _, second = build(tmp_path, [report(2, outage=False)], previous=first_payload)

    for field in ("recovered_at", "outage_started_at", "outage_days", "retained_since"):
        assert field not in second
