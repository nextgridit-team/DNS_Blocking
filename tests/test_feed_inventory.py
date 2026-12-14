"""Offline fixtures for the published-feed inventory.

These tests never touch the network or the live tree: every feed, quality report
and previous inventory is synthesised under ``tmp_path`` so the behaviour that
matters on a bad upstream day is reproducible.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import pathlib
import hashlib
import json
import pytest
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import feed_inventory  # noqa: E402


NOW = datetime(2026, 12, 9, 1, 55, tzinfo=timezone.utc)


def write_feed(root: Path, relative: str, *, generated: datetime, domains) -> Path:
    path = root / relative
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


def report_for(files, *, profile="services", unavailable=None):
    return {
        "generated_at": "2026-12-09T01:50:00+00:00",
        "profile": profile,
        "status": "passed",
        "unavailable_sources": unavailable or [],
        "summary": {"files_checked": len(files), "issues": 0, "total_domains": 0},
        "files": files,
        "issues": [],
    }


def file_entry(relative, *, group, service, count):
    return {
        "path": relative,
        "profile": "services",
        "kind": "service",
        "group": group,
        "service": service,
        "domain_count": count,
        "baseline_count": count,
        "delta_pct": 0.0,
    }


def build(root, reports, *, previous=None, required=None, max_age_days=1.0):
    return feed_inventory.build_inventory(
        reports,
        root=root,
        previous=previous,
        now=NOW,
        max_age_days=max_age_days,
        required_by_service=required or {},
    )


def rows_by_path(payload):
    return {row["path"]: row for row in payload["feeds"]}


def test_one_stale_required_feed_is_visible_while_its_sibling_succeeds(tmp_path):
    write_feed(
        tmp_path,
        "services/lists/tracking/frozen.txt",
        generated=NOW - timedelta(days=184),
        domains=["example-frozen.invalid"],
    )
    write_feed(
        tmp_path,
        "services/lists/tracking/live.txt",
        generated=NOW - timedelta(minutes=5),
        domains=["example-live.invalid", "example-live-2.invalid"],
    )
    reports = [
        report_for(
            [
                file_entry("services/lists/tracking/frozen.txt", group="tracking", service="frozen", count=1),
                file_entry("services/lists/tracking/live.txt", group="tracking", service="live", count=2),
            ]
        )
    ]

    payload = build(tmp_path, reports, required={"frozen": True, "live": True})
    rows = rows_by_path(payload)

    frozen = rows["services/lists/tracking/frozen.txt"]
    live = rows["services/lists/tracking/live.txt"]

    assert frozen["status"] == "published"
    assert frozen["freshness"] == "stale"
    assert frozen["fresh"] is False
    assert frozen["required"] is True
    assert frozen["age_days"] > 180

    assert live["freshness"] == "fresh"
    assert live["fresh"] is True
    assert live["entries"] == 2

    summary = payload["summary"]
    assert summary["feeds"] == 2
    assert summary["stale"] == 1
    assert summary["stale_required"] == 1
    assert summary["stale_required_paths"] == ["services/lists/tracking/frozen.txt"]
    assert summary["all_fresh"] is False


def test_failed_optional_provider_keeps_last_good_bytes_and_retrieval_date(tmp_path):
    relative = "services/lists/security/optional.txt"
    feed = write_feed(
        tmp_path,
        relative,
        generated=NOW - timedelta(days=3),
        domains=["example-retained.invalid"],
    )
    good_checksum = feed_inventory.sha256_file(feed)
    good_bytes = feed.stat().st_size

    previous = {
        "schema_version": 1,
        "feeds": [
            {
                "path": relative,
                "profile": "services",
                "kind": "service",
                "group": "security",
                "service": "optional",
                "entries": 1,
                "bytes": good_bytes,
                "sha256": good_checksum,
                "published_at": "2026-12-06 01:50:00 UTC",
                "retrieved_at": "2026-12-06 01:50:00 UTC",
                "freshness": "fresh",
                "fresh": True,
                "required": False,
                "status": "published",
                "source_urls": [],
            }
        ],
    }
    reports = [
        report_for(
            [file_entry(relative, group="security", service="optional", count=1)],
            unavailable=[
                {
                    "service": "optional",
                    "url": "https://feeds.example.invalid/optional.txt?auth=super-secret",
                    "reason": "Read timed out",
                }
            ],
        )
    ]

    payload = build(tmp_path, reports, previous=previous, required={"optional": False})
    row = rows_by_path(payload)[relative]

    assert row["status"] == "retained"
    assert row["sha256"] == good_checksum, "retained row must describe the bytes on disk"
    assert row["bytes"] == good_bytes
    assert row["retrieved_at"] == "2026-12-06 01:50:00 UTC", "retrieval must not advance"
    assert row["retained_since"] == "2026-12-06 01:50:00 UTC"
    assert row["retained_reason"] == "Read timed out"
    assert row["freshness"] == "stale"
    assert row["required"] is False
    assert row["source_urls"] == ["https://feeds.example.invalid/optional.txt"]
    assert payload["summary"]["retained"] == 1
    assert "super-secret" not in json.dumps(payload)


def test_recovery_is_reported_on_the_next_successful_update(tmp_path):
    relative = "services/lists/security/optional.txt"
    write_feed(
        tmp_path,
        relative,
        generated=NOW - timedelta(days=3),
        domains=["example-retained.invalid"],
    )
    reports = [
        report_for(
            [file_entry(relative, group="security", service="optional", count=1)],
            unavailable=[
                {
                    "service": "optional",
                    "url": "https://feeds.example.invalid/optional.txt",
                    "reason": "Read timed out",
                }
            ],
        )
    ]
    retained_payload = build(
        tmp_path, reports, required={"optional": False}, max_age_days=1.0
    )
    maintained = rows_by_path(retained_payload)[relative]
    assert maintained["status"] == "retained"

    # The provider comes back: the file is rewritten this run.
    feed = write_feed(
        tmp_path,
        relative,
        generated=NOW - timedelta(minutes=4),
        domains=["example-retained.invalid", "example-new.invalid"],
    )
    recovered_reports = [
        report_for([file_entry(relative, group="security", service="optional", count=2)])
    ]
    recovered_payload = build(
        tmp_path,
        recovered_reports,
        previous=retained_payload,
        required={"optional": False},
    )
    recovered = rows_by_path(recovered_payload)[relative]

    assert recovered["status"] == "published"
    assert recovered["entries"] == 2
    assert recovered["sha256"] == feed_inventory.sha256_file(feed)
    assert recovered["sha256"] != maintained["sha256"]
    # The retrieval stamp is the report's own generated_at, not the inventory
    # script's clock: the bytes were fetched when the tree was written, which is
    # minutes before this script runs (and hours before it, on a slow run).
    assert recovered["retrieved_at"] == "2026-12-09 01:50:00 UTC"
    assert "retained_since" not in recovered
    assert "retained_reason" not in recovered
    assert recovered["freshness"] == "fresh"
    assert recovered_payload["summary"]["retained"] == 0
    assert recovered_payload["summary"]["published"] == 1


def test_feed_that_vanished_is_listed_as_missing(tmp_path):
    previous = {
        "schema_version": 1,
        "feeds": [
            {
                "path": "services/lists/gone/feed.txt",
                "profile": "services",
                "kind": "service",
                "group": "gone",
                "service": "gone",
                "entries": 10,
                "bytes": 100,
                "sha256": "0" * 64,
                "published_at": "2026-12-06 01:50:00 UTC",
                "retrieved_at": "2026-12-06 01:50:00 UTC",
                "freshness": "fresh",
                "fresh": True,
                "required": True,
                "status": "published",
                "source_urls": [],
            }
        ],
    }
    payload = build(tmp_path, [report_for([])], previous=previous)
    row = rows_by_path(payload)["services/lists/gone/feed.txt"]

    assert row["status"] == "missing"
    assert row["sha256"] is None
    assert row["fresh"] is False
    assert payload["summary"]["missing"] == 1


def test_checksum_matches_published_bytes(tmp_path):
    relative = "services/lists/tracking/live.txt"
    feed = write_feed(
        tmp_path, relative, generated=NOW, domains=["example-live.invalid"]
    )
    payload = build(
        tmp_path,
        [report_for([file_entry(relative, group="tracking", service="live", count=1)])],
    )
    row = rows_by_path(payload)[relative]

    assert row["sha256"] == hashlib.sha256(feed.read_bytes()).hexdigest()
    assert row["bytes"] == feed.stat().st_size
    assert row["published_at"] == NOW.strftime("%Y-%m-%d %H:%M:%S UTC")


def test_retained_feed_without_previous_inventory_dates_from_its_own_bytes(tmp_path):
    """First run under the inventory: a retained feed still reports its real age."""
    relative = "services/lists/malware/frozen.txt"
    write_feed(
        tmp_path,
        relative,
        generated=NOW - timedelta(days=48),
        domains=["example-frozen.invalid"],
    )
    reports = [
        report_for(
            [file_entry(relative, group="malware", service="frozen", count=1)],
            unavailable=[
                {
                    "service": "frozen",
                    "url": "https://feeds.example.invalid/frozen.txt",
                    "reason": "410 Client Error: Gone",
                }
            ],
        )
    ]

    payload = build(tmp_path, reports, previous=None, required={"frozen": False})
    row = rows_by_path(payload)[relative]

    assert row["status"] == "retained"
    assert row["retrieved_at"] == row["published_at"]
    assert row["retained_since"] == row["published_at"]
    assert row["retrieved_at"] != "2026-12-09 01:55:00 UTC"
    assert row["freshness"] == "stale"


def test_scrub_url_drops_credentials_query_and_fragment():
    assert (
        feed_inventory.scrub_url(
            "https://user:pw@feeds.example.invalid/export.txt?auth=key#frag"
        )
        == "https://feeds.example.invalid/export.txt"
    )
    assert feed_inventory.scrub_url(None) == ""


def test_scrub_text_removes_a_key_quoted_inside_a_reason():
    """The reason string quotes the failing URL, so it needs the same scrub."""
    leaked = (
        "401 Client Error: Unauthorized for url: "
        "https://gated.example.invalid/f.txt?auth=SECRETKEY123"
    )
    cleaned = feed_inventory.scrub_text(leaked)
    assert "SECRETKEY123" not in cleaned
    assert cleaned.endswith("https://gated.example.invalid/f.txt")
    assert feed_inventory.scrub_text("token=hunter2 rejected") == "token=[redacted] rejected"
    assert feed_inventory.scrub_text(None) == ""


def test_a_retained_reason_cannot_carry_a_credential_into_the_report(tmp_path):
    relative = "services/lists/security/gated.txt"
    feed = write_feed(
        tmp_path,
        relative,
        generated=NOW - timedelta(days=2),
        domains=["gated-retained.invalid"],
    )
    reports = [
        report_for(
            [file_entry(relative, group="security", service="gated", count=1)],
            unavailable=[
                {
                    "service": "gated",
                    "url": "https://gated.example.invalid/f.txt?auth=SECRETKEY123",
                    "reason": (
                        "401 Client Error: Unauthorized for url: "
                        "https://gated.example.invalid/f.txt?auth=SECRETKEY123"
                    ),
                }
            ],
        )
    ]
    payload = build(tmp_path, reports, required={"gated": False})
    row = rows_by_path(payload)[relative]
    assert row["status"] == "retained"
    assert "SECRETKEY123" not in json.dumps(payload)
    assert row["retained_reason"].startswith("401 Client Error")
    assert feed_inventory.sha256_file(feed) == row["sha256"]


def test_required_flags_follow_the_policy_file_without_importing_the_generator(tmp_path):
    """An import failure used to empty the map, hiding stale required feeds."""
    policies = tmp_path / "policies.json"
    policies.write_text(
        json.dumps(
            {
                "defaults": {"required": True},
                "categories": {"malware": {"required": False}},
                "services": {
                    "plain": {"group": "abuse"},
                    "optional_group": {"group": "malware"},
                    "pinned": {"group": "malware", "required": True},
                },
            }
        ),
        encoding="utf-8",
    )
    flags = feed_inventory.required_services(policies)
    assert flags == {"plain": True, "optional_group": False, "pinned": True}


def test_an_unreadable_policy_file_fails_safe(tmp_path):
    flags = feed_inventory.required_services(tmp_path / "missing.json")
    assert flags == {}


def test_missing_generated_header_is_reported_as_unknown(tmp_path):
    relative = "services/lists/tracking/headerless.txt"
    path = tmp_path / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("0.0.0.0 example.invalid\n", encoding="utf-8")

    payload = build(
        tmp_path,
        [report_for([file_entry(relative, group="tracking", service="headerless", count=1)])],
    )
    row = rows_by_path(payload)[relative]

    assert row["freshness"] == "unknown"
    assert row["fresh"] is False
    assert row["published_at"] is None


def test_update_workflow_stages_the_inventory():
    """The inventory only helps a subscriber if it lands in the commit."""
    workflow = (REPO_ROOT / ".github" / "workflows" / "update.yml").read_text(
        encoding="utf-8"
    )
    assert "feed_inventory.json" in workflow


def test_update_script_refreshes_the_inventory_after_the_reports():
    script = (REPO_ROOT / "update.sh").read_text(encoding="utf-8")
    assert script.index("scripts/generate_repo_docs.py") < script.index(
        "scripts/feed_inventory.py"
    )


def test_write_inventory_is_minified_and_atomic(tmp_path):
    payload = build(tmp_path, [])
    target = tmp_path / "feed_inventory.json"
    feed_inventory.write_inventory(target, payload)

    text = target.read_text(encoding="utf-8")
    assert text.endswith("\n")
    assert len(text.strip().splitlines()) == 1, "the committed inventory is one line"
    assert json.loads(text) == payload
    assert not (tmp_path / "feed_inventory.json.tmp").exists()


def test_a_malformed_upstream_port_cannot_take_down_the_publish():
    """``urlsplit`` accepts ``h:abc``; only the ``port`` accessor raises."""
    assert feed_inventory.scrub_url("https://feeds.example.invalid:abc/export.txt") == (
        "https://feeds.example.invalid/export.txt"
    )
    assert feed_inventory.scrub_url("https://user:pw@h.example.invalid:abc/x.txt?k=v") == (
        "https://h.example.invalid/x.txt"
    )
    assert feed_inventory.scrub_url("https://[::1]:99999/x.txt") in {
        "https://[::1]:99999/x.txt",
        "https://[::1]/x.txt",
    }


def test_a_missing_report_keeps_its_feeds_visible_as_unreported(tmp_path):
    """A report that failed to load must not delete its profile from the page."""
    wanted = "rpz/lists/malware/threatfox.rpz"
    kept = "services/lists/abuse/blp_abuse.txt"
    write_feed(tmp_path, wanted, generated=NOW - timedelta(hours=2), domains=["a.invalid"])
    write_feed(tmp_path, kept, generated=NOW - timedelta(hours=2), domains=["b.invalid"])

    previous = {
        "feeds": [
            {"path": wanted, "profile": "rpz", "status": "published", "retrieved_at": "2026-12-08 01:00:00 UTC"},
            {"path": kept, "profile": "services", "status": "published", "retrieved_at": "2026-12-08 01:00:00 UTC"},
        ]
    }
    payload = build(tmp_path, [], previous=previous, required={})

    rows = rows_by_path(payload)
    assert wanted in rows, "an unreported feed used to vanish from the inventory"
    assert rows[wanted]["status"] == "unreported"
    assert rows[wanted]["fresh"] is False
    assert rows[wanted]["freshness"] == "unknown"
    assert rows[wanted]["sha256"] == feed_inventory.sha256_file(tmp_path / wanted)
    assert payload["summary"]["unreported"] == 2
    assert payload["summary"]["all_fresh"] is False


def test_incomplete_reports_are_recorded_and_never_call_the_tree_fresh(tmp_path):
    relative = "services/lists/tracking/live.txt"
    write_feed(tmp_path, relative, generated=NOW - timedelta(minutes=5), domains=["c.invalid"])
    reports = [report_for([file_entry(relative, group="tracking", service="live", count=1)])]

    complete = build(tmp_path, reports)
    assert complete["summary"]["complete"] is True
    assert complete["summary"]["incomplete_reports"] == []

    partial = feed_inventory.build_inventory(
        reports,
        root=tmp_path,
        now=NOW,
        max_age_days=1.0,
        incomplete_reports=["rpz/quality_report.json"],
    )
    assert partial["summary"]["complete"] is False
    assert partial["summary"]["incomplete_reports"] == ["rpz/quality_report.json"]
    assert partial["summary"]["all_fresh"] is False


def test_an_empty_inventory_is_never_reported_fresh():
    summary = feed_inventory.summarize([])
    assert summary["feeds"] == 0
    assert summary["all_fresh"] is False, "'0 feeds, all fresh' is the silent-green case"


def test_main_refuses_to_publish_an_inventory_it_could_not_build(tmp_path, capsys):
    """Exit non-zero so `set -e` aborts the publish instead of committing it."""
    write_feed(
        tmp_path,
        "services/recommended/home_safe.txt",
        generated=NOW - timedelta(minutes=5),
        domains=["g.invalid"],
    )
    output = tmp_path / "feed_inventory.json"
    code = feed_inventory.main(
        ["--output", str(output), "--root", str(tmp_path), "--report", str(tmp_path / "nope.json")]
    )
    assert code == 1
    assert "missing quality report" in capsys.readouterr().err


def test_the_headline_lists_the_readme_advertises_are_in_the_inventory(tmp_path):
    """The aggregated recommended lists are the product's URLs; they must appear."""
    write_feed(
        tmp_path,
        "services/recommended/home_safe.txt",
        generated=NOW - timedelta(minutes=5),
        domains=["d.invalid"],
    )
    write_feed(
        tmp_path,
        "rpz/recommended/security.rpz",
        generated=NOW - timedelta(minutes=5),
        domains=["e.invalid"],
    )

    payload = build(tmp_path, [report_for([])])
    rows = rows_by_path(payload)

    assert "services/recommended/home_safe.txt" in rows
    assert rows["services/recommended/home_safe.txt"]["kind"] == "recommended"
    assert rows["services/recommended/home_safe.txt"]["required"] is True
    assert rows["services/recommended/home_safe.txt"]["fresh"] is True
    assert rows["rpz/recommended/security.rpz"]["profile"] == "rpz"


def test_a_no_op_rerun_does_not_age_a_feed_forward(tmp_path):
    """Same bytes mean nothing was retrieved; the old timestamp is the honest one."""
    relative = "services/lists/tracking/steady.txt"
    feed = write_feed(tmp_path, relative, generated=NOW - timedelta(minutes=5), domains=["f.invalid"])
    reports = [report_for([file_entry(relative, group="tracking", service="steady", count=1)])]

    first = build(tmp_path, reports)
    previous = {"feeds": [{"path": relative, "sha256": feed_inventory.sha256_file(feed), "retrieved_at": "2026-12-01 09:00:00 UTC"}]}

    rerun = rows_by_path(build(tmp_path, reports, previous=previous))[relative]
    assert rerun["retrieved_at"] == "2026-12-01 09:00:00 UTC"


def test_the_committed_inventory_covers_the_urls_the_readme_hands_out():
    """A guard on the shipped artifact: the headline lists must be in it."""
    committed = json.loads((REPO_ROOT / "feed_inventory.json").read_text(encoding="utf-8"))
    paths = {row["path"] for row in committed["feeds"]}
    for expected in (
        "services/recommended/home_safe.txt",
        "services/recommended/family.txt",
        "services/recommended/aggressive.txt",
        "security/recommended/security.txt",
        "rpz/recommended/security.rpz",
    ):
        assert expected in paths, expected
    assert committed["schema_version"] == feed_inventory.SCHEMA_VERSION
    assert committed["summary"]["complete"] is True


def test_the_inventory_file_is_replaced_atomically(tmp_path, monkeypatch):
    """A reader must never see a half-written inventory, and no temp may survive."""
    target = tmp_path / "feed_inventory.json"
    target.write_text('{"feeds":[],"summary":{}}\n', encoding="utf-8")

    def explode(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(feed_inventory.json, "dumps", explode)
    with pytest.raises(OSError):
        feed_inventory.write_inventory(target, {"feeds": [], "summary": {}})
    monkeypatch.undo()

    assert target.read_text(encoding="utf-8") == '{"feeds":[],"summary":{}}\n'
    assert not list(tmp_path.glob("*.tmp"))


def test_an_unknown_service_defaults_to_required(tmp_path):
    """A policy that cannot be consulted must not quietly relax the gate."""
    relative = "services/lists/tracking/mystery.txt"
    write_feed(tmp_path, relative, generated=NOW - timedelta(days=9), domains=["h.invalid"])
    payload = feed_inventory.build_inventory(
        [report_for([file_entry(relative, group="tracking", service="mystery", count=1)])],
        root=tmp_path,
        now=NOW,
        max_age_days=1.0,
        required_by_service=None,
    )
    assert rows_by_path(payload)[relative]["required"] is True
    assert payload["summary"]["stale_required"] == 1


def _byte_mismatches(committed, root):
    mismatched, phantom = [], []
    for row in committed["feeds"]:
        path = pathlib.Path(root) / row["path"]
        if row["status"] in (feed_inventory.PUBLISHED, feed_inventory.RETAINED):
            if not path.is_file():
                phantom.append(f"{row['path']} ({row['status']}, no file)")
                continue
        if not path.is_file() or not isinstance(row.get("sha256"), str):
            continue
        payload = path.read_bytes()
        if len(payload) != row["bytes"]:
            mismatched.append(
                f"{row['path']}: {row['bytes']} bytes recorded, {len(payload)} on disk"
            )
        elif hashlib.sha256(payload).hexdigest() != row["sha256"]:
            mismatched.append(
                f"{row['path']}: sha256 recorded {row['sha256'][:12]}, "
                f"file is {hashlib.sha256(payload).hexdigest()[:12]}"
            )
    return mismatched, phantom


def test_the_committed_inventory_describes_the_bytes_it_ships_with():
    """The artifact is a promise about the tree, so the tree has to keep it.

    `feed_inventory.json` publishes a sha256 for every feed and the guide tells
    subscribers to compare it with `sha256sum` on their own copy. That only
    works if the committed inventory was generated from the committed feeds, and
    nothing else in the pipeline checks it: a branch that adds the inventory and
    then lands on a newer main ships a page that misdescribes every published
    file. Regenerating is `python scripts/feed_inventory.py`; this test is what
    makes it non-optional.

    Two modes, because a merge is a real state and a lie is not:

    * the artifact equals the newest stamp in the tree -> assert every byte
      exactly. This is the mode a pull request runs in, which is where the bug
      this test was written for (1440 of 1446 sha256s describing a different
      tree) would appear;
    * the artifact trails the tree -> the publisher only regenerates on its next
      run, so assert the lag is inside `INVENTORY_LAG_LIMIT_DAYS` and skip with
      the measured numbers. A lag past the limit is a broken regeneration step
      and fails, not skips.
    """
    committed = json.loads((REPO_ROOT / "feed_inventory.json").read_text(encoding="utf-8"))
    lag, generated, newest = feed_inventory.inventory_lag_days(committed, REPO_ROOT)
    mismatched, phantom = _byte_mismatches(committed, REPO_ROOT)
    assert not phantom, "inventory claims a published feed that is not in the tree: " + "; ".join(
        phantom[:5]
    )
    if lag > feed_inventory.INVENTORY_LAG_LIMIT_DAYS:
        pytest.fail(
            f"throttled regeneration: inventory generated {generated} but the tree's newest "
            f"feed is {newest} ({lag:.1f} days behind, limit "
            f"{feed_inventory.INVENTORY_LAG_LIMIT_DAYS}); run `python scripts/feed_inventory.py` "
            f"and commit the result"
        )
    if lag > 0:
        pytest.skip(
            f"inventory generated {generated}, tree newest {newest} ({lag:.2f} days behind): "
            f"{len(mismatched)} of {len(committed['feeds'])} rows disagree with the bytes on "
            f"disk; the next publish regenerates it and byte checks run again then"
        )
    assert not mismatched, (
        "committed inventory does not describe the committed feeds; "
        "run `python scripts/feed_inventory.py` and commit the result: " + "; ".join(mismatched[:5])
    )


def _stamp_mismatches(committed, root):
    """Rows whose `published_at` is not the stamp the file itself carries.

    `published_at` is documented as the feed's own `# Generated:` line, which is
    what a subscriber compares across a tree to tell a rebuilt file from a
    carried-over one. Bytes and sha256 cannot answer that: an upstream that
    serves identical content under a newer stamp produces the same bytes, and a
    retained feed is defined by its stamp *not* advancing.
    """
    mismatched = []
    for row in committed["feeds"]:
        if row["status"] not in (feed_inventory.PUBLISHED, feed_inventory.RETAINED):
            continue
        path = pathlib.Path(root) / row["path"]
        if not path.is_file():
            continue  # `_byte_mismatches` already reports a published row with no file
        recorded = feed_inventory.parse_stamp_text(row.get("published_at") or "")
        carried = feed_inventory.read_generated_stamp(path)
        if carried is None:
            mismatched.append(f"{row['path']}: file carries no Generated: stamp to compare")
        elif recorded is None or recorded != carried:
            mismatched.append(
                f"{row['path']}: published_at {row.get('published_at')!r} but the file says "
                f"{carried.strftime('%Y-%m-%d %H:%M:%S')}"
            )
    return mismatched


def test_the_committed_inventory_stamps_match_the_files_they_describe():
    """The field subscribers read to judge freshness has to come from the bytes.

    `FEED_STATUS.md` tells a reader to compare `# Generated:` stamps inside one
    tree, and `published_at` is that stamp. The byte test beside this one cannot
    police it - identical content under a new stamp has identical bytes - so
    without this the one field that distinguishes fresh from retained is the one
    field nothing re-derives from the tree.
    """
    committed = json.loads((REPO_ROOT / "feed_inventory.json").read_text(encoding="utf-8"))
    lag, generated, newest = feed_inventory.inventory_lag_days(committed, REPO_ROOT)
    if lag > feed_inventory.INVENTORY_LAG_LIMIT_DAYS:
        pytest.fail(
            f"throttled regeneration: inventory generated {generated} but the tree's newest "
            f"feed is {newest} ({lag:.1f} days behind, limit "
            f"{feed_inventory.INVENTORY_LAG_LIMIT_DAYS}); run `python scripts/feed_inventory.py` "
            f"and commit the result"
        )
    mismatched = _stamp_mismatches(committed, REPO_ROOT)
    if lag > 0:
        pytest.skip(
            f"inventory generated {generated}, tree newest {newest} ({lag:.2f} days behind): "
            f"{len(mismatched)} row(s) disagree with their file's stamp; the next publish "
            f"regenerates it and this check runs again then"
        )
    assert not mismatched, (
        "committed inventory stamps do not match the files it describes; "
        "run `python scripts/feed_inventory.py` and commit the result: " + "; ".join(mismatched[:5])
    )


def test_a_row_whose_stamp_the_file_does_not_carry_is_reported(tmp_path):
    """A row that names a build its file never carried is the drift this closes."""
    published = "services/lists/tracking/current.txt"
    write_feed(tmp_path, published, generated=NOW, domains=["a.invalid"])
    retained = "services/lists/tracking/stale.txt"
    write_feed(tmp_path, retained, generated=NOW - timedelta(days=40), domains=["b.invalid"])
    unstamped = "services/lists/tracking/unstamped.txt"
    (tmp_path / unstamped).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / unstamped).write_text("# Title: no stamp here\n0.0.0.0 c.invalid\n", encoding="utf-8")
    same_day = "services/lists/tracking/same_day.txt"
    write_feed(tmp_path, same_day, generated=NOW - timedelta(minutes=30), domains=["d.invalid"])

    committed = {
        "feeds": [
            {"path": published, "status": feed_inventory.PUBLISHED,
             "published_at": NOW.strftime("%Y-%m-%d %H:%M:%S UTC")},
            {"path": retained, "status": feed_inventory.RETAINED,
             "published_at": NOW.strftime("%Y-%m-%d %H:%M:%S UTC")},
            {"path": unstamped, "status": feed_inventory.PUBLISHED,
             "published_at": NOW.strftime("%Y-%m-%d %H:%M:%S UTC")},
            # two builds on one day differ only in the time: the daily publisher
            # runs more than once, so a date-only comparison would pass this
            {"path": same_day, "status": feed_inventory.PUBLISHED,
             "published_at": NOW.strftime("%Y-%m-%d %H:%M:%S UTC")},
        ]
    }

    mismatched = _stamp_mismatches(committed, tmp_path)
    reported = "\n".join(mismatched)
    assert published not in reported, "a row that matches its own file was reported"
    assert retained in reported, (
        "a retained row whose file is 40 days older than its recorded stamp was not reported"
    )
    assert unstamped in reported, "a row pointing at a file with no stamp was not reported"
    assert same_day in reported, (
        "a row claiming a later build the same day was not reported: the stamp is a "
        "timestamp, not a date"
    )

    # and the same rows pass once the record tells the truth
    committed["feeds"][1]["published_at"] = (NOW - timedelta(days=40)).strftime("%Y-%m-%d %H:%M:%S UTC")
    committed["feeds"][3]["published_at"] = (NOW - timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S UTC")
    committed["feeds"].pop(2)
    assert _stamp_mismatches(committed, tmp_path) == []


def _freshness_mismatches(committed):
    """Rows whose freshness verdict cannot be derived from the artifact's own clock.

    A subscriber reads `fresh` / `freshness` / `age_days` to decide whether a feed
    they subscribe to is current. All three are computed at build time from three
    numbers the artifact also publishes -- the run clock (`generated_at`), the
    feed's own `published_at`, and the limit it graded against
    (`max_age_days`) -- so every one of them is checkable after the fact, and
    nothing checked them. `_byte_mismatches` cannot answer this (a stale feed and a
    fresh one can carry identical bytes) and `_stamp_mismatches` stops at the
    stamp without grading it.
    """
    mismatched = []
    clock = feed_inventory.parse_stamp_text(committed.get("generated_at") or "")
    if clock is None:
        return [f"generated_at {committed.get('generated_at')!r} is not a timestamp"]
    limit = committed.get("max_age_days")
    if not isinstance(limit, (int, float)) or limit <= 0:
        mismatched.append(f"max_age_days {limit!r} cannot grade anything")

    for row in committed["feeds"]:
        path = str(row.get("path"))
        published = feed_inventory.parse_stamp_text(row.get("published_at") or "")
        age = row.get("age_days")
        freshness = row.get("freshness")
        fresh = row.get("fresh")

        if published is None:
            if age is not None:
                mismatched.append(f"{path}: age_days {age!r} with no published_at to measure it")
            if freshness != feed_inventory.UNKNOWN or fresh:
                mismatched.append(
                    f"{path}: freshness {freshness!r}/fresh {fresh!r} for a row with no stamp"
                )
            continue

        if published > clock:
            mismatched.append(
                f"{path}: published_at {row.get('published_at')} is later than "
                f"generated_at {committed.get('generated_at')}"
            )
            continue
        expected_age = (clock - published).total_seconds() / 86400.0
        if age is None:
            mismatched.append(f"{path}: published_at {row.get('published_at')} but no age_days")
            continue
        if abs(age - expected_age) > 0.002:
            mismatched.append(
                f"{path}: age_days {age}, but generated_at - published_at is "
                f"{expected_age:.3f} days"
            )
        expected = feed_inventory.STALE if expected_age > limit else feed_inventory.FRESH
        if freshness != expected:
            mismatched.append(
                f"{path}: freshness {freshness!r}, but {expected_age:.2f} days against a "
                f"{limit} day limit is {expected!r}"
            )
        if bool(fresh) != (expected == feed_inventory.FRESH):
            mismatched.append(
                f"{path}: fresh {fresh!r} disagrees with freshness {freshness!r}"
            )
    return mismatched


def test_the_committed_freshness_verdict_is_recomputable_from_the_clock_it_records():
    """The verdict a subscriber reads has to follow from the numbers beside it.

    `summary.stale`, `summary.all_fresh` and each row's `fresh` are the fields
    README and FEED_STATUS tell a reader to trust, and they are relative numbers:
    they only mean anything against the instant the run recorded as
    `generated_at`. A row that says `fresh` while its own age exceeds the
    artifact's own `max_age_days` is an answer a subscriber cannot reproduce --
    which is the one property that makes the field worth reading.
    """
    committed = json.loads((REPO_ROOT / "feed_inventory.json").read_text(encoding="utf-8"))
    lag, generated, newest = feed_inventory.inventory_lag_days(committed, REPO_ROOT)
    if lag > feed_inventory.INVENTORY_LAG_LIMIT_DAYS:
        pytest.fail(
            f"throttled regeneration: inventory generated {generated} but the tree's newest "
            f"feed is {newest} ({lag:.1f} days behind, limit "
            f"{feed_inventory.INVENTORY_LAG_LIMIT_DAYS}); run `python scripts/feed_inventory.py` "
            f"and commit the result"
        )
    mismatched = _freshness_mismatches(committed)
    if lag > 0:
        pytest.skip(
            f"inventory generated {generated}, tree newest {newest} ({lag:.2f} days behind): "
            f"{len(mismatched)} row(s) grade against a clock the tree has moved past; the next "
            f"publish regenerates it and this check runs again then"
        )
    assert not mismatched, (
        "committed inventory freshness does not follow from its own clock and limit; "
        "run `python scripts/feed_inventory.py` and commit the result: "
        + "; ".join(mismatched[:5])
    )


def _summary_drift(committed):
    """Where the committed `summary` disagrees with what its own rows produce.

    `summarize()` is the publisher's function, so re-running it over the rows
    checks the block without restating the rule: a hand-edited `all_fresh`, a
    `stale_paths` list that omits a row, or a count that moved when the rows did
    all show up here.
    """
    expected = feed_inventory.summarize(
        committed.get("feeds") or [], committed.get("summary", {}).get("incomplete_reports") or []
    )
    summary = committed.get("summary") or {}
    return [
        f"{key}: committed {summary.get(key)!r}, rows say {value!r}"
        for key, value in expected.items()
        if summary.get(key) != value
    ]


def test_the_committed_summary_is_the_one_its_rows_produce():
    """Read the totals from the summary block, so the block must be the rows' own."""
    committed = json.loads((REPO_ROOT / "feed_inventory.json").read_text(encoding="utf-8"))
    drift = _summary_drift(committed)
    assert not drift, (
        "committed summary is not what its own rows produce: " + "; ".join(drift[:5])
    )


def test_a_summary_its_own_rows_do_not_produce_is_reported(tmp_path):
    """A block that says all-fresh over a stale row is the answer this catches."""
    feeds = [
        {"path": "services/lists/a/current.txt", "status": feed_inventory.PUBLISHED,
         "freshness": feed_inventory.FRESH, "required": True},
        {"path": "services/lists/a/old.txt", "status": feed_inventory.RETAINED,
         "freshness": feed_inventory.STALE, "required": False},
    ]
    honest = {"summary": feed_inventory.summarize(feeds), "feeds": feeds}
    assert _summary_drift(honest) == []
    assert honest["summary"]["stale"] == 1
    assert honest["summary"]["all_fresh"] is False

    for key, wrong in (
        ("all_fresh", True),
        ("stale", 0),
        ("stale_paths", []),
        ("retained", 0),
        ("feeds", 1),
    ):
        drifted = {"summary": dict(honest["summary"], **{key: wrong}), "feeds": feeds}
        assert any(
            entry.startswith(f"{key}:") for entry in _summary_drift(drifted)
        ), f"a summary claiming {key}={wrong!r} was not reported"


def test_a_verdict_its_own_clock_does_not_support_is_reported(tmp_path):
    """Each way the block can drift from the rows is caught by name."""
    clock = "2026-12-09 01:55:00 UTC"

    def row(relative, published_at, age_days, freshness, fresh):
        return {
            "path": relative,
            "status": feed_inventory.PUBLISHED,
            "published_at": published_at,
            "age_days": age_days,
            "freshness": freshness,
            "fresh": fresh,
        }

    committed = {
        "generated_at": clock,
        "max_age_days": 1.0,
        "feeds": [
            # honest: 1 hour old against a 1 day limit
            row("services/lists/a/ec.txt", "2026-12-09 00:55:00 UTC", 0.0417,
                feed_inventory.FRESH, True),
            # 2 days old but recorded as fresh: the clock says stale
            row("services/lists/a/two-days.txt", "2026-12-07 01:55:00 UTC", 2.0,
                feed_inventory.FRESH, True),
            # age_days that its own two stamps do not produce
            row("services/lists/a/skew.txt", "2026-12-08 01:55:00 UTC", 0.5,
                feed_inventory.FRESH, True),
            # a stamp in the future of the clock that measures it
            row("services/lists/a/future.txt", "2026-12-10 01:55:00 UTC", 0.0,
                feed_inventory.FRESH, True),
            # no stamp at all, graded anyway
            row("services/lists/a/unstamped.txt", None, 3.0,
                feed_inventory.STALE, False),
        ],
    }

    reported = "\n".join(_freshness_mismatches(committed))
    assert "services/lists/a/ec.txt" not in reported, "an honest row was reported"
    assert "two-days.txt" in reported, "a row graded fresh past its own limit was not reported"
    assert "skew.txt" in reported, "an age_days its own stamps do not produce was not reported"
    assert "future.txt" in reported, "a stamp later than the run clock was not reported"
    assert "later than" in reported, (
        "a future stamp was graded by arithmetic instead of being named as one"
    )
    assert "unstamped.txt" in reported, "a row graded without a stamp was not reported"

    committed["feeds"] = [committed["feeds"][0]]
    committed["feeds"].append(
        row("services/lists/a/old.txt", "2026-12-06 01:55:00 UTC", 3.0,
            feed_inventory.STALE, False)
    )
    assert _freshness_mismatches(committed) == []


def _block_mismatches(committed):
    """Where the artifact's own top-level block disagrees with its rows or its schema.

    `profiles` is a coverage claim: it says which profiles the rows cover, and
    the page points a reader at it to know the scope. `schema_version` says which
    layout the rows use, so a reader can tell whether a field was added instead
    of guessing. Neither was checked against the rows or against the module that
    writes them, and both are cheap to bind.
    """
    mismatched = []
    if committed.get("schema_version") != feed_inventory.SCHEMA_VERSION:
        mismatched.append(
            f"schema_version {committed.get('schema_version')!r}, but this tree writes "
            f"{feed_inventory.SCHEMA_VERSION}"
        )
    if feed_inventory.parse_stamp_text(committed.get("generated_at") or "") is None:
        mismatched.append(f"generated_at {committed.get('generated_at')!r} is not a timestamp")
    limit = committed.get("max_age_days")
    if not isinstance(limit, (int, float)) or limit <= 0:
        mismatched.append(f"max_age_days {limit!r} cannot grade anything")
    if not isinstance(committed.get("feeds"), list) or not committed["feeds"]:
        mismatched.append("feeds is not a non-empty list")
    if not isinstance(committed.get("summary"), dict):
        mismatched.append("summary is not an object")
    run_id = committed.get("run_id")
    if run_id is not None and not (isinstance(run_id, str) and run_id.isdigit()):
        mismatched.append(f"run_id {run_id!r} is not a workflow run id")

    declared = committed.get("profiles")
    if not isinstance(declared, list) or not declared:
        return mismatched + [f"profiles {declared!r} is not a non-empty list"]
    carried = {str(row.get("profile")) for row in committed["feeds"] if row.get("profile")}
    unlisted = sorted(carried - set(map(str, declared)))
    phantom = sorted(set(map(str, declared)) - carried)
    if unlisted:
        mismatched.append(f"rows carry profiles the block does not list: {unlisted}")
    if phantom:
        mismatched.append(f"the block lists profiles no row carries: {phantom}")
    return mismatched


def test_the_committed_inventory_block_describes_the_rows_it_ships():
    """The block a reader consults for scope and layout has to match the rows."""
    committed = json.loads((REPO_ROOT / "feed_inventory.json").read_text(encoding="utf-8"))
    mismatched = _block_mismatches(committed)
    assert not mismatched, (
        "committed inventory block does not describe its own rows; "
        "run `python scripts/feed_inventory.py` and commit the result: "
        + "; ".join(mismatched[:5])
    )


def test_a_block_that_misdescribes_its_rows_is_reported(tmp_path):
    """A profile list that names a profile no row carries is the drift this closes."""
    feeds = [
        {"path": "services/lists/a/one.txt", "status": feed_inventory.PUBLISHED, "profile": "services"},
        {"path": "rpz/lists/a/two.rpz", "status": feed_inventory.PUBLISHED, "profile": "rpz"},
    ]
    honest = {
        "schema_version": feed_inventory.SCHEMA_VERSION,
        "generated_at": NOW.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "max_age_days": 1.0,
        "profiles": ["rpz", "services"],
        "run_id": "49205851706",
        "summary": feed_inventory.summarize(feeds),
        "feeds": feeds,
    }
    assert _block_mismatches(honest) == []

    for key, wrong, fragment in (
        ("profiles", ["rpz", "services", "security"], "no row carries"),
        ("profiles", ["rpz"], "does not list"),
        ("schema_version", feed_inventory.SCHEMA_VERSION + 1, "schema_version"),
        ("generated_at", "yesterday", "not a timestamp"),
        ("max_age_days", 0, "cannot grade"),
        ("run_id", "run-49205851706", "workflow run id"),
        ("feeds", [], "non-empty"),
        ("summary", None, "not an object"),
    ):
        drifted = dict(honest, **{key: wrong})
        reported = "\n".join(_block_mismatches(drifted))
        assert fragment in reported, f"{key}={wrong!r} was not reported: {reported!r}"


def test_a_merge_window_is_measured_not_assumed(tmp_path):
    """Lag is derived from the artifact and the bytes, so a merge excuses nothing by name."""
    root = tmp_path
    (root / "lists").mkdir()
    feed = root / "lists" / "a.txt"
    feed.write_text("# Generated: 2026-12-11 02:00:00 UTC\n0.0.0.0 a.test\n", encoding="utf-8")
    inventory = {
        "generated_at": "2026-12-10 02:00:00 UTC",
        "feeds": [{"path": "lists/a.txt", "status": feed_inventory.PUBLISHED}],
    }
    lag, generated, newest = feed_inventory.inventory_lag_days(inventory, root)
    assert generated == "2026-12-10 02:00:00 UTC"
    assert newest == "2026-12-11 02:00:00 UTC"
    assert lag == pytest.approx(1.0, abs=0.01)


def test_an_inventory_that_matches_the_tree_reports_no_lag(tmp_path):
    root = tmp_path
    (root / "lists").mkdir()
    (root / "lists" / "a.txt").write_text(
        "# Generated: 2026-12-11 02:00:00 UTC\n0.0.0.0 a.test\n", encoding="utf-8"
    )
    inventory = {
        "generated_at": "2026-12-11 02:00:00 UTC",
        "feeds": [{"path": "lists/a.txt", "status": feed_inventory.PUBLISHED}],
    }
    lag, _, _ = feed_inventory.inventory_lag_days(inventory, root)
    assert lag == 0.0
