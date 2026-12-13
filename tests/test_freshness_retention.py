"""Per-feed retention alarm: the check that a single dead source needs.

The tree-wide freshness gate answers "is a publisher alive". It cannot answer
"is this feed still being fetched": one dead optional source keeps serving its
last good file while its siblings move, so the tree looks healthy and the
subscriber quietly receives month-old domains.

`feed_inventory.json` already knows — every `retained` row carries
`retained_since`, the reason, and (with provenance) the source URL. These tests
pin the gate that reads it, using synthetic inventories so nothing here depends
on how stale the real feeds happen to be today.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_freshness  # noqa: E402


NOW = datetime(2026, 12, 11, 6, 0, tzinfo=timezone.utc)


def retained(**overrides):
    row = {
        "path": "services/lists/malware/threatfox.txt",
        "status": "retained",
        "retained_since": "2026-10-21 07:24:52 UTC",
        "retained_reason": "410 Client Error: Gone",
        "source_urls": ["https://threatfox.abuse.ch/export/json/domains/recent/"],
    }
    row.update(overrides)
    return row


def published(**overrides):
    row = {
        "path": "services/recommended/home_safe.txt",
        "status": "published",
        "retained_since": None,
        "retained_reason": None,
        "source_urls": [],
    }
    row.update(overrides)
    return row


def write_inventory(tmp_path: Path, rows) -> Path:
    path = tmp_path / "feed_inventory.json"
    path.write_text(json.dumps({"schema_version": 2, "feeds": rows}), encoding="utf-8")
    return path


def test_a_feed_inside_the_limit_passes(tmp_path):
    path = write_inventory(tmp_path, [retained(retained_since="2026-12-01 00:00:00 UTC")])

    ok, messages = check_freshness.retained_rows(path, 30, NOW)

    assert ok
    assert any("none older than the 30-day retention limit" in message for message in messages)


def test_a_feed_past_the_limit_fails_and_names_the_feed(tmp_path):
    """The age, the reason and the upstream all have to be in the message.

    Whoever reads this has to decide whether to replace the source or retire the
    feed, and they should not have to go looking for any of the three.
    """
    path = write_inventory(tmp_path, [retained()])

    ok, messages = check_freshness.retained_rows(path, 30, NOW)

    assert not ok
    reported = " ".join(messages)
    assert "services/lists/malware/threatfox.txt" in reported
    assert "50.9 days" in reported
    assert "410 Client Error: Gone" in reported
    assert "source https://threatfox.abuse.ch" in reported


def test_the_limit_is_a_limit_not_a_rounding_suggestion(tmp_path):
    path = write_inventory(tmp_path, [retained(retained_since="2026-11-11 06:00:00 UTC")])

    ok, _ = check_freshness.retained_rows(path, 30, NOW)

    assert ok, "exactly 30.0 days old is within a 30-day limit"


def test_a_young_retention_does_not_mask_an_old_one(tmp_path):
    path = write_inventory(
        tmp_path,
        [
            retained(path="services/lists/malware/urlhaus.txt", retained_since="2026-12-10 00:00:00 UTC"),
            retained(),
        ],
    )

    ok, messages = check_freshness.retained_rows(path, 30, NOW)

    assert not ok
    over = [message for message in messages if "retained for" in message]
    assert len(over) == 1
    assert "threatfox.txt" in over[0]


def test_published_rows_are_never_judged_by_this_check(tmp_path):
    """A published row's age is the tree's age, which the other gate owns."""
    path = write_inventory(
        tmp_path, [published(retained_since="2020-01-01 00:00:00 UTC")]
    )

    ok, messages = check_freshness.retained_rows(path, 30, NOW)

    assert ok
    assert any("no feed is retained" in message for message in messages)


def test_a_retained_row_without_a_date_is_named_rather_than_ignored(tmp_path):
    path = write_inventory(tmp_path, [retained(retained_since=None)])

    ok, messages = check_freshness.retained_rows(path, 30, NOW)

    # Unknown age is not proof of a violation, but it must not be silent either.
    assert ok
    assert any("age unknown" in message for message in messages)
    assert any("threatfox" in message for message in messages)


def test_a_reason_and_a_source_are_optional(tmp_path):
    path = write_inventory(
        tmp_path, [retained(retained_reason=None, source_urls=[])]
    )

    ok, messages = check_freshness.retained_rows(path, 30, NOW)

    assert not ok
    assert "no reason recorded" in " ".join(messages)


@pytest.mark.parametrize(
    "content",
    ["not json", "[]", json.dumps({"feeds": {}}), json.dumps({"rows": []})],
)
def test_an_unreadable_inventory_fails_closed(tmp_path, content):
    """A monitor asked to judge retention must not pass when it cannot read it."""
    path = tmp_path / "feed_inventory.json"
    path.write_text(content)

    ok, messages = check_freshness.retained_rows(path, 30, NOW)

    assert not ok
    assert messages


def test_a_missing_inventory_fails_closed(tmp_path):
    ok, messages = check_freshness.retained_rows(tmp_path / "absent.json", 30, NOW)

    assert not ok
    assert any("missing" in message for message in messages)


def test_the_check_is_off_unless_asked_for(tmp_path, monkeypatch):
    """Opt-in matters: an alarm that fires before its subject is decided is noise.

    The directory has no inventory and the tree is made fresh, so the only thing
    this test can catch is the retention check running by itself.
    """
    monkeypatch.setattr(
        check_freshness, "check_paths", lambda *a, **k: (True, ["tree: fine"])
    )
    # `checkout_behind` arrives with the --ref change (#72); nothing here depends on it.
    monkeypatch.chdir(tmp_path)

    assert check_freshness.main(["--max-age-days", "3"]) == 0


def test_the_cli_fails_and_reports_the_retention(tmp_path, monkeypatch):
    monkeypatch.setattr(
        check_freshness, "check_paths", lambda *a, **k: (True, ["tree: fine"])
    )
    # `checkout_behind` arrives with the --ref change (#72); nothing here depends on it.
    inventory = write_inventory(tmp_path, [retained()])
    summary = tmp_path / "summary.md"

    code = check_freshness.main(
        [
            "--max-age-days",
            "3",
            "--retained-max-days",
            "30",
            "--inventory",
            str(inventory),
            # No register: these cases are about a retention nothing explains.
            # The shipped default would exempt the abuse.ch URLs they use.
            "--known-retired",
            str(tmp_path / "no-register.json"),
            "--now",
            "2026-12-11T06:00:00+00:00",
            "--output",
            str(summary),
        ]
    )

    assert code == 1
    text = summary.read_text()
    assert "## Retained feeds" in text
    assert "threatfox.txt" in text
    assert "source decision" in text


def test_the_cli_passes_when_everything_is_current(tmp_path, monkeypatch):
    monkeypatch.setattr(
        check_freshness, "check_paths", lambda *a, **k: (True, ["tree: fine"])
    )
    # `checkout_behind` arrives with the --ref change (#72); nothing here depends on it.
    inventory = write_inventory(
        tmp_path, [retained(retained_since="2026-12-10 00:00:00 UTC")]
    )

    code = check_freshness.main(
        [
            "--retained-max-days",
            "30",
            "--inventory",
            str(inventory),
            # No register: these cases are about a retention nothing explains.
            # The shipped default would exempt the abuse.ch URLs they use.
            "--known-retired",
            str(tmp_path / "no-register.json"),
            "--now",
            "2026-12-11T06:00:00+00:00",
        ]
    )

    assert code == 0


def test_a_failing_retention_check_does_not_relabel_a_fresh_tree(tmp_path, monkeypatch, capsys):
    """Two independent questions, two labels.

    The first version printed one global verdict against both lists, so a fresh
    tree was reported as STALE because a feed somewhere was retained, and an
    over-limit feed could be reported as OK because the tree was moving. Both
    mislead the reader about which thing to fix.
    """
    monkeypatch.setattr(
        check_freshness,
        "check_paths",
        lambda *a, **k: (True, ["services: newest header is 0.2 days old — within the limit"]),
    )
    # `checkout_behind` arrives with the --ref change (#72); nothing here depends on it.
    inventory = write_inventory(tmp_path, [retained()])

    code = check_freshness.main(
        [
            "--retained-max-days",
            "30",
            "--inventory",
            str(inventory),
            # No register: these cases are about a retention nothing explains.
            # The shipped default would exempt the abuse.ch URLs they use.
            "--known-retired",
            str(tmp_path / "no-register.json"),
            "--now",
            "2026-12-11T06:00:00+00:00",
        ]
    )

    out = capsys.readouterr().out
    tree_line = next(line for line in out.splitlines() if "services:" in line)
    retention_line = next(line for line in out.splitlines() if "threatfox" in line)
    assert code == 1
    assert tree_line.startswith("OK:")
    assert retention_line.startswith("STALE:")
