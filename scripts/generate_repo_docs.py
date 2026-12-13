#!/usr/bin/env python3
"""Regenerate the machine-readable docs from the tree and the quality reports.

``llms.txt``, ``llms-full.txt`` and ``repo-index.json`` were written by hand on
2026-04-27 and never touched again. By December they still called the old
``sparksbenjamin`` account canonical, carried no list counts at all, and named
neither the freshness monitor nor the CI gate, so any reader (or LLM) that
trusted them was working from an April picture of this repository.

The fix is to stop hand-maintaining them: every fact below is read from the
published tree (categories, profiles, workflow schedules) or from the generated
``quality_report.json`` files (file and domain counts), so the docs cannot drift
from what the pipeline actually produced. ``update.sh`` runs this after the
validator, and ``--check`` fails when the committed docs no longer match what the
generator would write.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


REPO_ROOT = Path(__file__).resolve().parents[1]

#: The repository these docs point at. The feeds are published from this account,
#: not from the personal fork the first draft of these files named.
REPO_URL = "https://github.com/nextgridit-team/DNS_Blocking"
RAW_BASE = "https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main"
BLOB_BASE = f"{REPO_URL}/blob/main"

#: Files this generator owns, in write order.
DOC_PATHS: Tuple[str, ...] = ("llms.txt", "llms-full.txt", "repo-index.json")

#: Layers that ship a quality report: id, root, report, README, description.
REPORT_LAYERS: Tuple[Dict[str, str], ...] = (
    {
        "id": "services",
        "root": "services",
        "report": "services/quality_report.json",
        "readme": "services/README.md",
        "description": (
            "Standard hosts-style blocklists using registrable-domain oriented "
            "outputs for broad DNS filter compatibility."
        ),
    },
    {
        "id": "security",
        "root": "security",
        "report": "security/quality_report.json",
        "readme": "security/README.md",
        "description": (
            "Exact-host security blocklists for phishing, malware, scams, "
            "dynamic DNS, and badware hosters."
        ),
    },
    {
        "id": "rpz",
        "root": "rpz",
        "report": "rpz/quality_report.json",
        "readme": "rpz/README.md",
        "description": (
            "RPZ outputs generated from the same exact-host security layer for "
            "Unbound and similar resolvers."
        ),
    },
)

#: Hardening outputs have no quality report, so they are counted from the files
#: themselves. The key is the public name ``repo-index.json`` has always used;
#: the hosts file and its RPZ twin share a stem, so the RPZ one carries a
#: ``_rpz`` suffix instead of colliding with (and silently overwriting) the
#: hosts list.
HARDENING_OUTPUTS: Tuple[Tuple[str, str], ...] = (
    ("brand_impersonation", "hardening/categories/brand_impersonation.txt"),
    (
        "active_impersonation",
        "hardening/active_impersonation/categories/active_impersonation.txt",
    ),
    (
        "active_impersonation_rpz",
        "hardening/active_impersonation/categories/active_impersonation.rpz",
    ),
)

#: The stable schedule keys ``repo-index.json`` has always published, mapped to
#: the workflow that implements them. A workflow not listed here is keyed by its
#: file stem, so the map grows instead of the published keys disappearing.
SCHEDULE_ROLES: Dict[str, str] = {
    "update.yml": "services",
    "update_twisted.yml": "hardening",
    "update_active_impersonation.yml": "active_impersonation",
    "freshness.yml": "freshness",
}

#: Human names for the layers, so a heading never reads "Rpz".
LAYER_TITLES: Dict[str, str] = {
    "services": "Services",
    "security": "Security",
    "rpz": "RPZ",
    "hardening": "Hardening",
    "tunneling": "Tunneling",
}

#: One-line "best for" copy per published profile, keyed by ``<layer>/<stem>``.
#: The services and RPZ trees both publish a stem called ``security``.
PROFILE_BEST_FOR: Dict[str, str] = {
    "services/home_safe": "Most home users",
    "services/family": "Shared devices and kid-safe networks",
    "services/aggressive": "Stronger all-in-one blocking",
    "security/security": "Exact-host phishing and malware blocking",
    "rpz/security": "Unbound and RPZ-capable resolvers",
}

#: Profile ids that cannot be read off the file stem: the RPZ tree publishes a
#: ``security.rpz`` alongside the services/security ``security.txt`` it mirrors.
PROFILE_ID: Dict[str, str] = {"rpz/security": "security_rpz"}

#: Reading order for the profiles: the ones a new user should read first.
PROFILE_ORDER: Tuple[str, ...] = ("home_safe", "family", "aggressive", "security", "security_rpz")

#: Profiles whose raw URL is under the RPZ tree, not the hosts-file trees.
PROFILE_LAYER: Dict[str, str] = {
    "home_safe": "services",
    "family": "services",
    "aggressive": "services",
    "security": "security",
    "security_rpz": "rpz",
}

#: Documents an LLM or directory reader is sent to. Only files that exist are
#: published, so an entry here is safe before its doc lands - but the generated
#: files are compared byte-for-byte in CI, so adding an entry and the doc that
#: satisfies it must land together.
PROFILE_DOCUMENTS: Tuple[str, ...] = (
    "README.md",
    "PUBLISHING_POLICY.md",
    "FEED_STATUS.md",
    "DNS_Bypass.md",
    "services/README.md",
    "security/README.md",
    "rpz/README.md",
    "hardening/README.md",
    "hardening/active_impersonation/README.md",
    "tunneling/README.md",
)

#: Tooling an integrator is expected to care about, with the fact that makes it
#: worth naming. Kept short on purpose: a list of every script ages badly.
KEY_SCRIPTS: Tuple[Tuple[str, str], ...] = (
    ("scripts/generator.py", "the only blocklist builder"),
    ("scripts/validate_lists.py", "writes the per-layer quality reports"),
    ("scripts/tunneling.py", "writes the tunneling trees"),
    ("scripts/generate_repo_docs.py", "writes these machine-readable docs"),
    ("scripts/check_freshness.py", "fails when published outputs stop ageing out"),
    ("scripts/verify_published_load.py", "loads the published feeds into a real resolver"),
    ("scripts/source_policies.json", "shared-infrastructure and noisy-match policy"),
)

SEARCH_KEYWORDS: Tuple[str, ...] = (
    "dns blocklist",
    "dns blocking",
    "pihole blocklist",
    "adguard home blocklist",
    "unbound rpz",
    "nextdns custom list",
    "phishing domain list",
    "malware domain list",
    "scam domain list",
    "parental control dns list",
    "social network blocklist",
    "streaming blocklist",
    "gaming blocklist",
    "torrent blocklist",
    "dns bypass blocking",
    "url shortener blocking",
)

DAY_NAMES = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")

HEADER_LINE = re.compile(r"^[#;]\s*(.+?)\s*$")
WORKFLOW_NAME = re.compile(r"^name:\s*(.+?)\s*$", re.MULTILINE)
WORKFLOW_CRON = re.compile(
    r"^\s*-\s*cron:\s*(?:'([^']*)'|\"([^\"]*)\"|(\S+))\s*$", re.MULTILINE
)


def load_report(path: Path) -> Optional[Dict[str, Any]]:
    """Return a parsed ``quality_report.json``, or ``None`` when it is absent."""
    if not path.is_file():
        return None
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None


def report_counts(report: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Read the published size out of one quality report.

    ``domain_count`` is per file and is summed here the same way the validator
    sums it, so the number in the docs is the number in the report's
    ``summary.total_domains`` rather than a fourth opinion.
    """
    if not report:
        return {"files_checked": None, "domains": None, "status": None, "generated_at": None}
    summary = report.get("summary") or {}
    domains = summary.get("total_domains")
    if domains is None:
        domains = sum(int(entry.get("domain_count") or 0) for entry in report.get("files") or [])
    return {
        "files_checked": summary.get("files_checked"),
        "domains": domains,
        "status": report.get("status"),
        "generated_at": report.get("generated_at"),
    }


def category_counts(report: Optional[Dict[str, Any]]) -> Dict[str, int]:
    """Sum each category's domains out of one quality report."""
    counts: Dict[str, int] = {}
    for entry in (report or {}).get("files") or []:
        group = str(entry.get("group") or "")
        counts[group] = counts.get(group, 0) + int(entry.get("domain_count") or 0)
    return counts


def list_categories(root: Path, layer_root: str) -> List[str]:
    """Return the categories the tree actually publishes, sorted."""
    lists_dir = root / layer_root / "lists"
    if not lists_dir.is_dir():
        return []
    return sorted(path.name for path in lists_dir.iterdir() if path.is_dir())


def count_host_lines(path: Path) -> Optional[int]:
    """Count ``0.0.0.0 host`` lines in an aggregate list, skipping headers."""
    if not path.is_file():
        return None
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped and not stripped.startswith(("#", ";")):
                total += 1
    return total


def parse_header(path: Path, max_lines: int = 10) -> Dict[str, str]:
    """Read a generated list's ``# Key: value`` header into a mapping."""
    header: Dict[str, str] = {}
    if not path.is_file():
        return header
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for _ in range(max_lines):
            line = handle.readline()
            if not line:
                break
            match = HEADER_LINE.match(line.rstrip("\n"))
            if not match:
                break
            text = match.group(1)
            if ":" in text:
                key, _, value = text.partition(":")
                header[key.strip().lower()] = value.strip()
            else:
                header.setdefault("title", text.strip())
    return header


def humanize_cron(expression: str) -> str:
    """Render the crons this repository uses as English, or the raw expression."""
    fields = expression.split()
    if len(fields) != 5:
        return expression
    minute, hour, dom, month, dow = fields
    if not (minute.isdigit() and hour.isdigit()) or dom != "*" or month != "*":
        return expression
    clock = f"{int(hour):02d}:{int(minute):02d} UTC"
    if dow == "*":
        return f"daily at {clock}"
    days: List[str] = []
    for part in dow.split(","):
        if "-" in part:
            start, _, end = part.partition("-")
            if start.isdigit() and end.isdigit():
                span = range(int(start), int(end) + 1)
                days.extend(DAY_NAMES[index % 7] for index in span)
            continue
        if part.isdigit():
            days.append(DAY_NAMES[int(part) % 7])
    if not days:
        return expression
    if len(days) == 7:
        return f"daily at {clock}"
    if len(days) == 1:
        return f"{days[0]} at {clock}"
    return f"{', '.join(days[:-1])} and {days[-1]} at {clock}"


def read_scheduled_workflows(workflows_dir: Path) -> List[Dict[str, str]]:
    """Return every scheduled workflow as ``{name, file, cron, schedule}``.

    Parsed textually: the pipeline venv carries no YAML library, and the part
    that matters here is one ``cron:`` line per file.
    """
    scheduled: List[Dict[str, str]] = []
    if not workflows_dir.is_dir():
        return scheduled
    for path in sorted(workflows_dir.glob("*.y*ml")):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        match = WORKFLOW_CRON.search(text)
        if not match:
            continue
        cron = next(group for group in match.groups() if group is not None)
        name_match = WORKFLOW_NAME.search(text)
        scheduled.append(
            {
                "name": name_match.group(1) if name_match else path.stem,
                "file": f".github/workflows/{path.name}",
                "cron": cron,
                "schedule": humanize_cron(cron),
            }
        )
    scheduled.sort(key=lambda entry: (entry["cron"].split()[1], entry["cron"].split()[0], entry["file"]))
    return scheduled


def build_services_profiles(root: Path) -> List[Dict[str, Any]]:
    """Describe every published recommended profile from its own header."""
    profiles: List[Dict[str, Any]] = []
    for layer_root, suffix in (("services", "txt"), ("security", "txt"), ("rpz", "rpz")):
        directory = root / layer_root / "recommended"
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob(f"*.{suffix}")):
            relative = path.relative_to(root).as_posix()
            header = parse_header(path)
            included = header.get("included categories", "")
            original = header.get("original domains (before deduplication)", "")
            profiles.append(
                {
                    "id": PROFILE_ID.get(f"{layer_root}/{path.stem}", path.stem),
                    "layer": PROFILE_LAYER.get(path.stem, layer_root),
                    "path": relative,
                    "raw_url": f"{RAW_BASE}/{relative}",
                    "title": header.get("title", path.stem.replace("_", " ").title()),
                    "best_for": PROFILE_BEST_FOR.get(f"{layer_root}/{path.stem}", ""),
                    "included_categories": [item.strip() for item in included.split(",") if item.strip()],
                    "original_domains": int(original) if original.isdigit() else None,
                    "generated_at": header.get("generated"),
                }
            )
    profiles.sort(
        key=lambda profile: (
            PROFILE_ORDER.index(profile["id"]) if profile["id"] in PROFILE_ORDER else len(PROFILE_ORDER),
            profile["layer"],
        )
    )
    return profiles


def build_layer(root: Path, spec: Dict[str, str]) -> Dict[str, Any]:
    """Describe one report-backed layer: what it publishes and how big it is."""
    report = load_report(root / spec["report"])
    counts = category_counts(report)
    categories = list_categories(root, spec["root"])
    return {
        "description": spec["description"],
        "readme": spec["readme"],
        "quality_report": spec["report"],
        "categories": categories,
        "counts": {
            **report_counts(report),
            "category_domains": {name: counts[name] for name in categories if name in counts},
        },
    }


def build_other_layers(root: Path) -> Dict[str, Any]:
    """Describe the two layers that publish without a quality report.

    Their output keys are public API: ``repo-index.json`` has named
    ``brand_impersonation``, ``active_impersonation`` and
    ``active_impersonation_rpz`` since the first draft, so the generated file
    keeps those exact keys and targets. Per-output sizes live beside them under
    ``outputs`` where the key is repeated, never substituted for the path.
    """
    hardening: Dict[str, Any] = {
        "description": (
            "Optional DNSTwist-derived lookalike blocking and live "
            "active-impersonation review outputs."
        ),
        "readme": "hardening/README.md",
    }
    hardening_outputs: Dict[str, Any] = {}
    hosts_entries = 0
    for key, relative in HARDENING_OUTPUTS:
        entries = count_host_lines(root / relative)
        if relative.endswith(".txt") and entries is not None:
            hosts_entries += entries
        hardening_outputs[key] = {
            "path": relative,
            "entries": entries,
            "generated_at": parse_header(root / relative).get("generated"),
        }
        hardening[key] = relative
    hardening["outputs"] = hardening_outputs
    hardening["totals"] = {"domains": hosts_entries, "files": len(hardening_outputs)}

    tunneling_root = root / "tunneling"
    tunneling_categories: Dict[str, int] = {}
    if tunneling_root.is_dir():
        for directory in sorted(path for path in tunneling_root.iterdir() if path.is_dir()):
            count = sum(1 for _ in directory.rglob("*.txt"))
            if count:
                tunneling_categories[directory.name] = count
    tunneling_files = sum(tunneling_categories.values())
    tunneling = {
        "description": "VPN and proxy-related DNS blocking outputs for bypass reduction.",
        "readme": "tunneling/README.md",
        "outputs": {
            name: {"path": f"tunneling/{name}", "files": count}
            for name, count in sorted(tunneling_categories.items())
        },
        "totals": {"domains": None, "files": tunneling_files},
    }
    return {"hardening": hardening, "tunneling": tunneling}


def build_update_schedule(scheduled: List[Dict[str, str]]) -> Dict[str, Any]:
    """Publish the schedule under its long-standing keys, plus the per-file detail.

    ``repo-index.json`` has always answered ``update_schedule.services`` and
    friends with a human sentence, so those keys stay; the cron and workflow
    file each one comes from live under ``workflows``.
    """
    schedule: Dict[str, Any] = {}
    workflows: Dict[str, Any] = {}
    for entry in scheduled:
        stem = Path(entry["file"]).name
        schedule[SCHEDULE_ROLES.get(stem, Path(stem).stem.replace("-", "_"))] = entry["schedule"]
        workflows[entry["file"]] = {
            "name": entry["name"],
            "cron": entry["cron"],
            "schedule": entry["schedule"],
        }
    schedule["workflows"] = workflows
    return schedule


def build_index(root: Path) -> Dict[str, Any]:
    """Build the whole structured index the three doc files are rendered from."""
    layers: Dict[str, Any] = {}
    for spec in REPORT_LAYERS:
        layers[spec["id"]] = build_layer(root, spec)
    layers.update(build_other_layers(root))

    scheduled = read_scheduled_workflows(root / ".github" / "workflows")
    key_docs = [path for path in PROFILE_DOCUMENTS if (root / path).is_file()]

    return {
        "name": "DNS Blocking",
        "repository": REPO_URL,
        "raw_base": RAW_BASE,
        "summary": (
            "Public DNS blocklists, exact-host security feeds, RPZ policies, and optional "
            "hardening outputs for Pi-hole, AdGuard Home, Unbound, NextDNS, and similar DNS "
            "filtering setups."
        ),
        "keywords": list(SEARCH_KEYWORDS),
        "suggested_github_topics": [
            "dns-blocklist",
            "dns-filtering",
            "domain-blocklist",
            "pihole",
            "adguard-home",
            "unbound",
            "rpz",
            "nextdns",
            "phishing",
            "malware",
            "cybersecurity",
            "dns-security",
            "threat-intelligence",
            "content-filtering",
            "parental-controls",
        ],
        "targets": [
            "Pi-hole",
            "AdGuard Home",
            "Unbound",
            "NextDNS",
            "Other hosts-style or RPZ-capable DNS filters",
        ],
        "machine_readable_docs": {
            "llms": "llms.txt",
            "llms_full": "llms-full.txt",
            "repo_index": "repo-index.json",
            "feed_inventory": "feed_inventory.json",
            "generator": "scripts/generate_repo_docs.py",
        },
        "key_docs": key_docs,
        "recommended_profiles": build_services_profiles(root),
        "layers": layers,
        "update_schedule": build_update_schedule(scheduled),
        "tools": [{"path": path, "purpose": purpose} for path, purpose in KEY_SCRIPTS],
    }


def format_count(value: Optional[int]) -> str:
    """Format a domain count, or ``n/a`` when no report has produced one yet."""
    return "n/a" if value is None else f"{value:,}"


def format_stamp(counts: Dict[str, Any]) -> str:
    """Render the report stamp shown next to a layer's counts."""
    if not counts.get("generated_at"):
        return "no report yet"
    return f"{counts['generated_at']} ({counts.get('status') or 'unknown'})"


def render_layers_markdown(index: Dict[str, Any]) -> List[str]:
    """Render the layer table shared by both llms files."""
    lines = [
        "| Layer | Domains | Files | Quality report |",
        "|-------|---------|-------|----------------|",
    ]
    for name, layer in index["layers"].items():
        counts = layer.get("counts")
        if counts:
            lines.append(
                f"| {LAYER_TITLES.get(name, name)} | {format_count(counts.get('domains'))} | "
                f"{format_count(counts.get('files_checked'))} | {format_stamp(counts)} |"
            )
            continue
        # Layers without a quality report are counted from the files themselves,
        # so one of the two columns is legitimately unknown.
        totals = layer.get("totals") or {}
        lines.append(
            f"| {LAYER_TITLES.get(name, name)} | {format_count(totals.get('domains'))} | "
            f"{format_count(totals.get('files'))} | none (counted from the tree) |"
        )
    return lines


def render_llms(index: Dict[str, Any]) -> str:
    """Render ``llms.txt``: the short, machine-friendly entry point."""
    lines = [
        "# DNS Blocking",
        "",
        f"> {index['summary']}",
        "",
        f"Canonical repository: {index['repository']}",
        "",
        "<!-- Generated by scripts/generate_repo_docs.py from the published tree and the",
        "     quality reports. Do not edit by hand: ./update.sh rewrites this file. -->",
        "",
        "## What this project is",
        "",
        "- A multi-output DNS blocking repository with standard hosts lists, exact-host security "
        "lists, RPZ files, and optional hardening layers.",
        "- A one-stop source for phishing, malware, scam, tracking, adult, dating, social, "
        "streaming, gaming, DNS bypass, privacy, torrent, piracy, and similar DNS block categories.",
        "- A generated repository with validation, source policies, and automated updates.",
        "",
        "## Published feed sizes",
        "",
    ]
    lines.extend(render_layers_markdown(index))
    lines.extend(
        [
            "",
            "Counts are the `summary` block of each generated `quality_report.json`, so they "
            "describe the tree as it was last validated, not an older snapshot.",
            "",
            "## Best starting points",
            "",
        ]
    )
    for profile in index["recommended_profiles"]:
        best_for = f" - {profile['best_for']}" if profile["best_for"] else ""
        lines.append(f"- {profile['title']}: {profile['raw_url']}{best_for}")
    lines.extend(["", "## Key docs", ""])
    for path in index["key_docs"]:
        lines.append(f"- {path}: {BLOB_BASE}/{path}")
    lines.extend(["", "## Machine-readable files", ""])
    for label, path in (
        ("Full project summary", "llms-full.txt"),
        ("Structured repo index", "repo-index.json"),
        ("Services validation report", "services/quality_report.json"),
        ("Security validation report", "security/quality_report.json"),
        ("RPZ validation report", "rpz/quality_report.json"),
    ):
        lines.append(f"- {label}: {BLOB_BASE}/{path}")
    lines.extend(["", "## Update cadence", ""])
    for entry in index["update_schedule"]["workflows"].values():
        lines.append(f"- {entry['name']}: {entry['schedule']} (`{entry['cron']}`)")
    lines.extend(["", "## Search keywords", ""])
    lines.extend(f"- {keyword}" for keyword in index["keywords"])
    lines.append("")
    return "\n".join(lines)


def render_llms_full(index: Dict[str, Any]) -> str:
    """Render ``llms-full.txt``: the one-file briefing for an integrating agent."""
    lines = [
        "# DNS Blocking",
        "",
        f"> {index['summary']}",
        "",
        f"Canonical repository: {index['repository']}",
        "",
        "<!-- Generated by scripts/generate_repo_docs.py from the published tree and the",
        "     quality reports. Do not edit by hand: ./update.sh rewrites this file. -->",
        "",
        "## Overview",
        "",
        "DNS Blocking is a generated repository of DNS blocklists designed to be usable across "
        "common self-hosted DNS filtering stacks.",
        "",
        "Primary targets:",
        "",
    ]
    lines.extend(f"- {target}" for target in index["targets"])
    lines.extend(
        [
            "",
            "The repository is meant to be a one-stop source instead of requiring users to "
            "combine many unrelated public lists by hand.",
            "",
            "## Published sizes",
            "",
        ]
    )
    lines.extend(render_layers_markdown(index))
    lines.extend(
        [
            "",
            "Domain counts are per-file sums before cross-file deduplication, exactly as the "
            "validator reports them in `summary.total_domains`.",
            "",
        ]
    )

    for name, layer in index["layers"].items():
        title = LAYER_TITLES.get(name, name.replace("_", " ").title())
        lines.extend([f"### {title}", "", f"Path: `{name}/`", "", layer["description"], ""])
        counts = layer.get("counts")
        if counts:
            lines.extend(
                [
                    f"- Domains: {format_count(counts.get('domains'))}",
                    f"- Files validated: {format_count(counts.get('files_checked'))}",
                    f"- Validation: {format_stamp(counts)}",
                    "",
                ]
            )
        categories = layer.get("categories") or []
        outputs = layer.get("outputs") or {}
        if outputs:
            lines.extend(["Outputs:", ""])
            for output, detail in outputs.items():
                pieces = []
                if detail.get("entries") is not None:
                    pieces.append(f"{format_count(detail['entries'])} entries")
                if detail.get("files") is not None:
                    pieces.append(f"{format_count(detail['files'])} files")
                suffix = f" ({', '.join(pieces)})" if pieces else ""
                target = detail.get("path", output)
                lines.append(f"- `{output}` - `{target}`{suffix}")
            lines.append("")
        elif categories:
            by_category = (counts or {}).get("category_domains") or {}
            if not by_category:
                lines.extend(["Categories:", ""])
                lines.extend(f"- {category}" for category in categories)
                lines.append("")
            if by_category:
                lines.extend(["Domains per category:", ""])
                lines.extend(
                    f"- {category}: {format_count(domains)}"
                    for category, domains in by_category.items()
                )
                lines.append("")
        readme = layer.get("readme")
        if readme:
            lines.extend(["Docs:", "", f"- {BLOB_BASE}/{readme}", ""])

    lines.extend(["## Recommended profiles", ""])
    for profile in index["recommended_profiles"]:
        lines.extend([f"### {profile['title']}", ""])
        lines.append(f"- Path: `{profile['path']}`")
        lines.append(f"- Raw URL: {profile['raw_url']}")
        if profile["best_for"]:
            lines.append(f"- Best for: {profile['best_for']}")
        if profile["original_domains"] is not None:
            lines.append(f"- Original domains (before deduplication): {format_count(profile['original_domains'])}")
        if profile["included_categories"]:
            lines.append(f"- Categories: {', '.join(profile['included_categories'])}")
        lines.append("")

    lines.extend(
        [
            "## Trust and quality model",
            "",
            "The repository is not a raw dump of upstream feeds. It applies repository-side "
            "controls before publishing outputs.",
            "",
            "Those controls include:",
            "",
            "- Public Suffix List-aware domain normalization",
            "- Source policy filtering for shared infrastructure and known noisy matches",
            "- Separate output layers for registrable-domain, exact-host, and RPZ use cases",
            "- Generated validation reports for services, security, and RPZ outputs",
            "- Optional hardening layers kept separate from default home-safe lists",
            "- A freshness gate that fails the build when published headers age past three days",
            "",
            "Key files:",
            "",
        ]
    )
    lines.extend(f"- `{tool['path']}` - {tool['purpose']}" for tool in index["tools"])
    lines.extend(
        [
            "- `services/quality_report.json`, `security/quality_report.json`, "
            "`rpz/quality_report.json` - generated validation reports",
            "",
            "## Update cadence",
            "",
        ]
    )
    for path, entry in index["update_schedule"]["workflows"].items():
        lines.append(f"- {entry['name']} (`{path}`): {entry['schedule']}, cron `{entry['cron']}`")
    lines.extend(["", "## Docs", ""])
    lines.extend(f"- {BLOB_BASE}/{path}" for path in index["key_docs"])
    lines.extend(["", "## Search intent and keywords", "", "Useful phrases for this project include:", ""])
    lines.extend(f"- {keyword}" for keyword in index["keywords"])
    lines.extend(
        [
            "",
            "## Requesting a domain addition",
            "",
            "Additions are submitted as a pull request against `scripts/custom_domains.json`, "
            "which is the source configuration the publisher generates the services, security "
            "and RPZ outputs from.",
            "",
            "Use the detailed format, with a registrable domain (`example.com`, not "
            "`www.example.com`) and an existing category:",
            "",
            "```json",
            "{",
            '  "example_service": {',
            '    "category": "social_network",',
            '    "name": "Example Service",',
            '    "domains": ["example.com"]',
            "  }",
            "}",
            "```",
            "",
            "- Confirm the domain is owned or operated by the requested service, and give the "
            "reason it belongs in the list.",
            "- Include only domains that serve that service: no shared infrastructure, no "
            "unrelated lookalikes, no broad provider domains.",
            "- Edit the source JSON only. Generated files under `services/`, `security/` and "
            "`rpz/` are rebuilt by the update workflow, and the drift test rejects hand edits.",
            "- Run `python3 -m pytest -q` and `git diff --check` locally, and record in the pull "
            "request what you ran.",
            "",
            "Review covers ownership, scope, false-positive risk and the generated output.",
            "",
            "## Structured repo index",
            "",
            "For a machine-readable JSON summary, use:",
            "",
            "- `repo-index.json`",
            "",
        ]
    )
    return "\n".join(lines)


def generate(root: Path) -> Dict[str, str]:
    """Return every doc this generator owns, as ``path -> content``."""
    index = build_index(root)
    return {
        "llms.txt": render_llms(index),
        "llms-full.txt": render_llms_full(index),
        "repo-index.json": json.dumps(index, indent=2) + "\n",
    }


def atomic_write_text(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` without ever destroying the previous file.

    The content is rendered to a sibling temporary file and then swapped in with
    ``os.replace``, which is atomic on POSIX. A published feed is fetched straight
    from the repository, so a writer that truncates in place serves a half-written
    list for as long as the write takes, and forever if the run is killed midway.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp")
    try:
        tmp_path.write_text(content, encoding="utf-8")
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        default=str(REPO_ROOT),
        help="repository root to generate from (default: the tree this script lives in)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="do not write: exit 1 listing any doc that no longer matches the generator",
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    documents = generate(root)

    if args.check:
        stale = []
        for relative, content in documents.items():
            path = root / relative
            current = path.read_text(encoding="utf-8") if path.is_file() else None
            if current != content:
                stale.append(relative)
        if stale:
            for relative in stale:
                print(f"stale: {relative}", file=sys.stderr)
            print(
                "Machine-readable docs are out of date; run python3 scripts/generate_repo_docs.py.",
                file=sys.stderr,
            )
            return 1
        print(f"Machine-readable docs are current ({', '.join(documents)}).")
        return 0

    for relative, content in documents.items():
        path = root / relative
        atomic_write_text(path, content)
        print(f"wrote {relative} ({len(content)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
