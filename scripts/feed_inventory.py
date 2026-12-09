#!/usr/bin/env python3
"""Publish a machine-readable inventory of the feeds this repo serves.

The quality reports answer "did the tree that was just written pass its rules?".
They do not answer the operator's question: *which published feed is currently
serving stale bytes, when were those bytes last actually retrieved, and what
exactly is a subscriber downloading right now?*

This script builds ``feed_inventory.json`` from the three committed
``quality_report.json`` files plus the files themselves:

* one row per published feed, with entry count, byte size and a SHA-256 of the
  exact published bytes,
* the ``Generated:`` stamp inside the file and its age, so freshness is visible
  per feed instead of only as one number for the whole tree,
* ``retrieved_at``: the last time this feed's bytes were fetched successfully.
  A feed whose upstream failed keeps its last good file, so the timestamp stops
  advancing and the row is marked ``retained`` while its siblings keep moving,
* ``source_urls`` for feeds whose upstream is known to be down (credentials are
  scrubbed; nothing is written for URLs that were not fetched).

The previous inventory is read before the new one is written, so a retention
window survives across builds: a feed that has been serving the same bytes since
2026-06-07 shows that date, not the date of the last run that skipped it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)
from urllib.parse import urlsplit, urlunsplit

#: Bumped when a consumer would have to change its parsing.
SCHEMA_VERSION = 1

#: The profiles the daily publisher owns and the validator reports on. The
#: hardening and tunneling trees are written by their own workflows and are not
#: in this slice.
DEFAULT_REPORTS: Tuple[str, ...] = (
    "services/quality_report.json",
    "security/quality_report.json",
    "rpz/quality_report.json",
)

DEFAULT_OUTPUT = Path("feed_inventory.json")

#: Matches the freshness gate in the Update workflow.
DEFAULT_MAX_AGE_DAYS = 1.0

#: Status values a row can carry.
PUBLISHED = "published"
RETAINED = "retained"
MISSING = "missing"

FRESH = "fresh"
STALE = "stale"
UNKNOWN = "unknown"


def sha256_file(path: Path) -> Optional[str]:
    """Return the SHA-256 of a file's bytes, or None when it cannot be read."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def file_size(path: Path) -> Optional[int]:
    """Return a file's size in bytes, or None when it cannot be read."""
    try:
        return path.stat().st_size
    except OSError:
        return None


def scrub_url(url: Optional[str]) -> str:
    """Strip credentials, query and fragment so a public report leaks nothing.

    Upstream export URLs sometimes carry an API key in the query string (that is
    how the abuse.ch feeds are gated). The host and path are the useful part for
    an operator; everything else is dropped.
    """
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


_URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>]+")
_CREDENTIAL_PAIR = re.compile(
    r"(?i)\b(api[_-]?key|auth[_-]?key|auth|token|password|secret|signature|sig|key)=[^&\s\"'<>]*"
)


def scrub_text(text: Optional[str]) -> str:
    """Scrub URLs and query-style credentials out of a free-form reason.

    A quality report's ``reason`` comes from the HTTP layer, and that string can
    quote the failing URL verbatim (``401 ... for url: https://host/f.txt?key=
    SECRET``). Rows published from a gated upstream would then carry the key
    into a public file, so the reason is scrubbed the same way the URL field is.
    """
    if not text:
        return ""
    cleaned = _URL_IN_TEXT.sub(lambda match: scrub_url(match.group(0)), str(text))
    return _CREDENTIAL_PAIR.sub(r"\1=[redacted]", cleaned)


def parse_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parse a ``Generated:``-style or ISO 8601 stamp into an aware datetime."""
    if not value:
        return None
    text = str(value).strip()
    if text.upper().endswith(" UTC"):
        text = text[:-4] + "+00:00"
    text = text.replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


#: ``2026-12-08 01:50:23 UTC`` or ``2026-12-08T01:50:23Z`` as written in a header.
STAMP_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:\s*(?:UTC|Z))?",
)


def parse_stamp_text(text: str) -> Optional[datetime]:
    """Parse a header stamp out of free text, tolerating the comment markers."""
    match = STAMP_RE.search(text or "")
    if not match:
        return None
    return parse_timestamp(f"{match.group(1)}T{match.group(2)}Z")


def read_generated_stamp(path: Path, header_lines: int = 20) -> Optional[datetime]:
    """Return the newest parseable ``Generated:`` stamp in a file's header."""
    marker = "generated:"
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for _ in range(header_lines):
                line = handle.readline()
                if not line:
                    break
                lowered = line.lower()
                index = lowered.find(marker)
                if index == -1:
                    continue
                parsed = parse_stamp_text(line[index + len(marker):])
                if parsed is not None:
                    return parsed
    except OSError:
        return None
    return None


def load_inventory(path: Path) -> Optional[Dict]:
    """Read a previously published inventory, or None when there is not one."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def previous_rows(inventory: Optional[Dict]) -> Dict[str, Dict]:
    """Index a previous inventory by feed path."""
    rows: Dict[str, Dict] = {}
    for row in (inventory or {}).get("feeds") or []:
        path = row.get("path")
        if path:
            rows[str(path)] = row
    return rows


def outage_index(reports: Sequence[Dict]) -> Dict[str, Dict]:
    """Collect the optional-source outages recorded in the quality reports."""
    outages: Dict[str, Dict] = {}
    for report in reports:
        for entry in report.get("unavailable_sources") or []:
            service = entry.get("service") or entry.get("url") or ""
            if service and service not in outages:
                outages[str(service)] = entry
    return outages


def report_rows(reports: Sequence[Dict]) -> List[Dict]:
    """Flatten the per-file summaries out of the quality reports."""
    rows: List[Dict] = []
    for report in reports:
        for item in report.get("files") or []:
            path = item.get("path")
            if not path:
                continue
            rows.append(
                {
                    "path": str(path),
                    "profile": item.get("profile") or report.get("profile"),
                    "kind": item.get("kind"),
                    "group": item.get("group"),
                    "service": item.get("service"),
                    "entries": int(item.get("domain_count") or 0),
                    "baseline_entries": item.get("baseline_count"),
                }
            )
    return rows


def build_row(
    row: Dict,
    *,
    root: Path,
    previous: Optional[Dict],
    outage: Optional[Dict],
    run_retrieved_at: str,
    now: datetime,
    max_age_days: float,
    required: bool,
) -> Dict:
    """Build one inventory row, carrying retention state across builds."""
    path = root / row["path"]
    stamp = read_generated_stamp(path)
    age_days = None if stamp is None else max(
        (now - stamp).total_seconds() / 86400.0, 0.0
    )
    if stamp is None:
        freshness = UNKNOWN
    elif age_days is not None and age_days > max_age_days:
        freshness = STALE
    else:
        freshness = FRESH

    if stamp is not None:
        published_at = stamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        published_at = None

    if outage:
        status = RETAINED
        # A retained feed's bytes were last fetched when the file was written.
        # Carrying that date (rather than this run's) is the whole point: it is
        # the age the subscriber is actually being served.
        retrieved_at = (
            (previous or {}).get("retrieved_at")
            or (previous or {}).get("published_at")
            or published_at
        )
        retained_since = (
            (previous or {}).get("retained_since")
            or (previous or {}).get("retrieved_at")
            or published_at
        )
        retained_reason = scrub_text(outage.get("reason"))
    else:
        status = PUBLISHED
        retrieved_at = run_retrieved_at
        retained_since = None
        retained_reason = None

    built: Dict = {
        "path": row["path"],
        "profile": row.get("profile"),
        "kind": row.get("kind"),
        "group": row.get("group"),
        "service": row.get("service"),
        "entries": row.get("entries"),
        "baseline_entries": row.get("baseline_entries"),
        "bytes": file_size(path),
        "sha256": sha256_file(path),
        "published_at": published_at,
        "retrieved_at": retrieved_at,
        "age_days": None if age_days is None else round(age_days, 3),
        "freshness": freshness,
        "fresh": freshness == FRESH,
        "required": required,
        "status": status,
        "source_urls": [scrub_url(outage.get("url"))] if outage and outage.get("url") else [],
    }
    if retained_since:
        built["retained_since"] = retained_since
    if retained_reason:
        built["retained_reason"] = retained_reason
    return built


def missing_rows(
    known: Dict[str, Dict], seen_paths: Iterable[str], root: Path
) -> List[Dict]:
    """Rows for feeds the previous inventory listed but this run did not write."""
    present = set(seen_paths)
    rows: List[Dict] = []
    for path, previous in sorted(known.items()):
        if path in present or (root / path).exists():
            continue
        row = dict(previous)
        row["status"] = MISSING
        row["freshness"] = UNKNOWN
        row["fresh"] = False
        row["bytes"] = None
        row["sha256"] = None
        rows.append(row)
    return rows


def summarize(rows: Sequence[Dict]) -> Dict:
    """Summarise the inventory for quick inspection and for a CI summary line."""
    counts = {
        PUBLISHED: 0,
        RETAINED: 0,
        MISSING: 0,
    }
    stale: List[str] = []
    stale_required: List[str] = []
    for row in rows:
        status = str(row.get("status"))
        if status in counts:
            counts[status] += 1
        if row.get("freshness") == STALE:
            stale.append(str(row.get("path")))
            if row.get("required"):
                stale_required.append(str(row.get("path")))
    return {
        "feeds": len(rows),
        "published": counts[PUBLISHED],
        "retained": counts[RETAINED],
        "missing": counts[MISSING],
        "stale": len(stale),
        "stale_required": len(stale_required),
        "stale_paths": stale,
        "stale_required_paths": stale_required,
        "all_fresh": not stale,
    }


def build_inventory(
    reports: Sequence[Dict],
    *,
    root: Path = Path("."),
    previous: Optional[Dict] = None,
    now: Optional[datetime] = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
    required_by_service: Optional[Dict[str, bool]] = None,
    run_retrieved_at: Optional[str] = None,
) -> Dict:
    """Build the inventory payload from quality reports plus the published tree."""
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    retrieved_stamp = run_retrieved_at or reference.strftime("%Y-%m-%d %H:%M:%S UTC")

    prior = previous_rows(previous)
    outages = outage_index(reports)

    rows: List[Dict] = []
    for item in report_rows(reports):
        service = item.get("service")
        outage = outages.get(str(service)) if service else None
        required = True
        if required_by_service is not None and service is not None:
            required = bool(required_by_service.get(str(service), True))
        rows.append(
            build_row(
                item,
                root=root,
                previous=prior.get(item["path"]),
                outage=outage,
                run_retrieved_at=retrieved_stamp,
                now=reference,
                max_age_days=max_age_days,
                required=required,
            )
        )

    rows.extend(missing_rows(prior, (row["path"] for row in rows), root))
    rows.sort(key=lambda row: str(row["path"]))

    payload: Dict = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": reference.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "max_age_days": max_age_days,
        "profiles": sorted({str(row.get("profile")) for row in rows if row.get("profile")}),
        "summary": summarize(rows),
        "feeds": rows,
    }
    run_id = os.environ.get("GITHUB_RUN_ID")
    if run_id:
        payload["run_id"] = run_id
    return payload


def write_inventory(path: Path, payload: Dict) -> None:
    """Write the inventory atomically so a reader never sees a partial file.

    The file is minified because it is committed by every scheduled build: at
    ~1,400 feeds the indented form is 40% larger for no readability the reader
    of a JSON document needs.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n"
    tmp.write_text(body, encoding="utf-8")
    os.replace(tmp, path)


def required_services(policies_path: Optional[Path] = None) -> Dict[str, bool]:
    """Map every service in the source policies to its effective required flag.

    Read straight from ``source_policies.json`` instead of importing the
    generator: an import failure used to swallow every flag and return ``{}``,
    which silently turned stale *required* feeds into "optional provider down".
    Resolution order matches the generator's own layering (defaults, then the
    service's category, then the service).
    """
    path = (
        Path(policies_path)
        if policies_path is not None
        else Path(__file__).resolve().parent / "source_policies.json"
    )
    try:
        policies = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        logger.warning(
            "source policies unreadable at %s (%s); treating every feed as required",
            path,
            error,
        )
        return {}
    defaults = policies.get("defaults") or {}
    categories = policies.get("categories") or {}
    flags: Dict[str, bool] = {}
    for service_id, policy in (policies.get("services") or {}).items():
        policy = policy or {}
        group = policy.get("group")
        effective = policy.get("required")
        if effective is None:
            effective = (categories.get(group) or {}).get("required")
        if effective is None:
            effective = defaults.get("required", True)
        flags[str(service_id)] = bool(effective)
    return flags


def load_reports(paths: Sequence[str]) -> List[Dict]:
    """Load quality reports that exist; a missing report is not fatal here."""
    reports: List[Dict] = []
    for raw in paths:
        path = Path(raw)
        try:
            reports.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return reports


def render_summary(payload: Dict) -> str:
    """Render a compact markdown summary for a CI job summary."""
    summary = payload.get("summary") or {}
    lines = [
        "## Feed inventory",
        "",
        f"- feeds: {summary.get('feeds', 0)} "
        f"(published {summary.get('published', 0)}, "
        f"retained {summary.get('retained', 0)}, "
        f"missing {summary.get('missing', 0)})",
        f"- stale: {summary.get('stale', 0)} "
        f"(required {summary.get('stale_required', 0)})",
    ]
    for path in summary.get("stale_required_paths") or []:
        lines.append(f"- STALE REQUIRED: {path}")
    for path in summary.get("stale_paths") or []:
        if path not in (summary.get("stale_required_paths") or []):
            lines.append(f"- stale: {path}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report",
        dest="reports",
        action="append",
        help="quality report to read; may be repeated",
    )
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--previous", help="previous inventory (defaults to --output when it exists)")
    parser.add_argument("--root", default=".")
    parser.add_argument("--max-age-days", type=float, default=DEFAULT_MAX_AGE_DAYS)
    parser.add_argument("--now", help="reference time (ISO 8601), for tests")
    parser.add_argument("--summary-output", help="append the markdown summary here")
    args = parser.parse_args(argv)

    output = Path(args.output)
    previous_path = Path(args.previous) if args.previous else output
    previous = load_inventory(previous_path)

    reference = None
    if args.now:
        reference = parse_timestamp(args.now)
        if reference is None:
            print(f"Invalid --now value: {args.now}", file=sys.stderr)
            return 2

    payload = build_inventory(
        load_reports(args.reports or list(DEFAULT_REPORTS)),
        root=Path(args.root),
        previous=previous,
        now=reference,
        max_age_days=args.max_age_days,
        required_by_service=required_services(),
    )
    write_inventory(output, payload)

    summary = payload["summary"]
    print(
        f"feed inventory: {summary['feeds']} feeds, "
        f"{summary['published']} published, {summary['retained']} retained, "
        f"{summary['missing']} missing, {summary['stale']} stale "
        f"({summary['stale_required']} required)"
    )
    for path in summary["stale_required_paths"]:
        print(f"STALE REQUIRED: {path}", file=sys.stderr)

    if args.summary_output:
        with open(args.summary_output, "a", encoding="utf-8") as handle:
            handle.write(render_summary(payload) + "\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
