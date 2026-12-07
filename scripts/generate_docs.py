#!/usr/bin/env python3
"""Generate the machine-readable docs from the current tree.

``llms.txt``, ``llms-full.txt`` and ``repo-index.json`` were hand-written on
2026-04-27 and nothing refreshed them: they still named the repository by its
old owner (``sparksbenjamin``, now only a rename redirect) and carried no list
counts at all, so a reader had no way to tell whether the numbers they describe
matched the published feeds. Generation moves the first problem out of range
(repository identity comes from one constant) and makes the second measurable
(counters come from ``<layer>/quality_report.json``, which the pipeline rewrites
on every run).

Run it after validation, which is what ``update.sh`` does:

    python3 scripts/generate_docs.py            # write the three files
    python3 scripts/generate_docs.py --check    # exit 1 if any file is stale
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

#: The repository these documents describe. One constant, so a rename can never
#: leave the docs pointing at a different account again.
CANONICAL_OWNER = "nextgridit-team"
CANONICAL_REPO = "DNS_Blocking"
REPO_SLUG = f"{CANONICAL_OWNER}/{CANONICAL_REPO}"
REPO_URL = f"https://github.com/{REPO_SLUG}"
RAW_URL = f"https://raw.githubusercontent.com/{REPO_SLUG}/main"

#: Documents this script owns, relative to the repository root.
OUTPUT_FILES: Dict[str, str] = {
    "llms": "llms.txt",
    "llms_full": "llms-full.txt",
    "repo_index": "repo-index.json",
}

#: Layers that publish a validation report, in the order the docs introduce them.
#: ``unit`` is what ``total_domains`` counts in that layer.
REPORTED_LAYERS: Sequence[Dict[str, str]] = (
    {
        "id": "services",
        "title": "Services",
        "path": "services",
        "readme": "services/README.md",
        "report": "services/quality_report.json",
        "unit": "domains",
        "description": (
            "Standard hosts-style blocklists using registrable-domain oriented "
            "outputs for broad DNS filter compatibility."
        ),
        "start_here": "services/recommended/home_safe.txt",
    },
    {
        "id": "security",
        "title": "Security",
        "path": "security",
        "readme": "security/README.md",
        "report": "security/quality_report.json",
        "unit": "domains",
        "description": (
            "Exact-host security blocklists for phishing, malware, scams, "
            "dynamic DNS, and badware hosters."
        ),
        "start_here": "security/recommended/security.txt",
    },
    {
        "id": "rpz",
        "title": "RPZ",
        "path": "rpz",
        "readme": "rpz/README.md",
        "report": "rpz/quality_report.json",
        "unit": "RPZ rules",
        "description": (
            "RPZ outputs generated from the same exact-host security layer for "
            "Unbound and similar resolvers."
        ),
        "start_here": "rpz/recommended/security.rpz",
    },
)

#: Layers kept out of the reported set: they have their own workflows and no
#: quality report, so the docs describe them without quoting counts.
OPTIONAL_LAYERS: Sequence[dict] = (
    {
        "id": "hardening",
        "title": "Hardening",
        "path": "hardening",
        "readme": "hardening/README.md",
        "description": (
            "Optional DNSTwist-derived lookalike blocking and live "
            "active-impersonation review outputs."
        ),
        "outputs": [
            "hardening/categories/brand_impersonation.txt",
            "hardening/active_impersonation/categories/active_impersonation.txt",
            "hardening/active_impersonation/categories/active_impersonation.rpz",
        ],
        "docs": [
            {"label": "Hardening layer", "path": "hardening/README.md"},
            {
                "label": "Active impersonation review",
                "path": "hardening/active_impersonation/README.md",
            },
        ],
        "workflow": "update_twisted.yml",
        "schedule_label": "hardening",
    },
    {
        "id": "tunneling",
        "title": "Tunneling",
        "path": "tunneling",
        "readme": "tunneling/README.md",
        "description": "VPN and proxy-related DNS blocking outputs for bypass reduction.",
        "outputs": [],
        "docs": [{"label": "Tunneling lists", "path": "tunneling/README.md"}],
        "workflow": None,
        "schedule_label": None,
    },
)

#: Which workflow publishes which schedule entry documented in the files.
SCHEDULE_WORKFLOWS: Sequence[Dict[str, str]] = (
    {"label": "services", "workflow": "update.yml"},
    {"label": "hardening", "workflow": "update_twisted.yml"},
    {"label": "active_impersonation", "workflow": "update_active_impersonation.yml"},
)

#: Recommended profiles that get a named section. ``best_for`` and ``focus`` are
#: editorial, so they live here; every ``path`` is checked against the tree.
PROFILES: Sequence[Dict[str, str]] = (
    {
        "id": "home_safe",
        "name": "Home Safe",
        "path": "services/recommended/home_safe.txt",
        "layer": "services",
        "best_for": "most home users",
        "focus": (
            "abuse, badware hosters, dynamic DNS, malware, phishing, redirects, "
            "scams, tracking"
        ),
    },
    {
        "id": "family",
        "name": "Family",
        "path": "services/recommended/family.txt",
        "layer": "services",
        "best_for": "shared devices and kid-safe networks",
        "focus": "Home Safe plus adult, dating, drugs, gambling, and vaping",
    },
    {
        "id": "aggressive",
        "name": "Aggressive",
        "path": "services/recommended/aggressive.txt",
        "layer": "services",
        "best_for": "users who want stronger category blocking in one file",
        "focus": (
            "Family plus crypto, piracy, torrent, and related higher-friction "
            "categories"
        ),
    },
    {
        "id": "security",
        "name": "Security",
        "path": "security/recommended/security.txt",
        "layer": "security",
        "best_for": "users who want exact-host phishing and malware blocking",
        "focus": "exact-host phishing, malware, scam, dynamic DNS, badware hosters",
    },
    {
        "id": "security_rpz",
        "name": "Security RPZ",
        "path": "rpz/recommended/security.rpz",
        "layer": "rpz",
        "best_for": "Unbound and RPZ-capable resolvers",
        "focus": "the security layer as a resolver-native response-policy zone",
    },
)

#: Search phrases the docs advertise. Kept stable on purpose: they are the
#: strings a summariser is meant to match.
KEYWORDS: Sequence[str] = (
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
    "social media blocklist",
    "streaming blocklist",
    "gaming blocklist",
    "torrent blocklist",
    "dns bypass blocking",
)

GITHUB_TOPICS: Sequence[str] = (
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
)

DAY_NAMES: Sequence[str] = (
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
)


class DocGenerationError(RuntimeError):
    """Raised when the tree cannot describe itself (missing report, path, ...)."""


def _display(path: Path) -> str:
    """Path relative to the tree when possible, absolute otherwise."""
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def _read_json(path: Path) -> dict:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise DocGenerationError(
            f"{_display(path)} is missing; run the pipeline before "
            "generating the docs"
        ) from exc
    except json.JSONDecodeError as exc:
        raise DocGenerationError(f"{_display(path)} is not valid JSON") from exc


def _require(root: Path, relative: str) -> Path:
    path = root / relative
    if not path.exists():
        raise DocGenerationError(f"documented path does not exist: {relative}")
    return path


def normalize_stamp(value: str) -> str:
    """Trim an ISO 8601 stamp to seconds and ``Z`` so diffs stay readable."""
    return re.sub(r"\.\d+", "", value).replace("+00:00", "Z")


def describe_cron(expression: str) -> str:
    """Turn a five-field cron expression into ``Daily at HH:MM UTC`` prose.

    Only the shapes this repository schedules are handled (fixed minute/hour,
    either every day or a day-of-week list); anything else raises rather than
    writing a schedule the workflow does not actually run.
    """
    fields = expression.split()
    if len(fields) != 5:
        raise DocGenerationError(f"unexpected cron expression: {expression!r}")
    minute, hour, day_of_month, month, day_of_week = fields
    if not (minute.isdigit() and hour.isdigit()):
        raise DocGenerationError(f"unexpected cron minute/hour: {expression!r}")
    if day_of_month != "*" or month != "*":
        raise DocGenerationError(f"unexpected cron day/month: {expression!r}")
    clock = f"{int(hour):02d}:{int(minute):02d} UTC"
    if day_of_week == "*":
        return f"Daily at {clock}"
    days: List[str] = []
    for part in day_of_week.split(","):
        if not part.isdigit() or int(part) > 6:
            raise DocGenerationError(f"unexpected cron day-of-week: {expression!r}")
        days.append(DAY_NAMES[int(part)])
    if len(days) > 1:
        return f"{', '.join(days[:-1])}, and {days[-1]} at {clock}"
    return f"{days[0]} at {clock}"


def workflow_cron(root: Path, workflow: str) -> str:
    path = _require(root, f".github/workflows/{workflow}")
    match = re.search(r"-\s*cron:\s*'([^']+)'", path.read_text(encoding="utf-8"))
    if not match:
        raise DocGenerationError(f"{workflow} has no schedule entry")
    return match.group(1)


def layer_stats(root: Path) -> Dict[str, dict]:
    """Counters per reported layer, read from that layer's quality report."""
    stats: Dict[str, dict] = {}
    for layer in REPORTED_LAYERS:
        report_path = root / layer["report"]
        report = _read_json(report_path)
        summary = report.get("summary")
        if not isinstance(summary, dict):
            raise DocGenerationError(
                f"{layer['report']} has no summary block; regenerate it with "
                "scripts/validate_lists.py"
            )
        groups: Dict[str, Dict[str, int]] = {}
        for entry in report.get("files", []):
            group = str(entry.get("group", ""))
            if not group:
                continue
            bucket = groups.setdefault(group, {"files": 0, "domains": 0})
            bucket["files"] += 1
            bucket["domains"] += int(entry.get("domain_count", 0))
        stats[layer["id"]] = {
            "files": int(summary["files_checked"]),
            "domains": int(summary["total_domains"]),
            "unit": layer["unit"],
            "status": str(report.get("status", "")),
            "generated_at": normalize_stamp(str(report["generated_at"])),
            "groups": {name: groups[name] for name in sorted(groups)},
            "categories": [
                name
                for name in sorted(
                    p.name
                    for p in (root / layer["path"] / "lists").iterdir()
                    if p.is_dir()
                )
            ],
        }
    return stats


def update_schedule(root: Path) -> Dict[str, str]:
    return {
        entry["label"]: describe_cron(workflow_cron(root, entry["workflow"]))
        for entry in SCHEDULE_WORKFLOWS
    }


def _fmt(number: int) -> str:
    return f"{number:,}"


def _size_line(layer_id: str, stats: Dict[str, dict]) -> str:
    layer = stats[layer_id]
    return (
        f"- `{layer_id}`: {_fmt(layer['files'])} files, "
        f"{_fmt(layer['domains'])} {layer['unit']} "
        f"(validation report `{layer['generated_at']}`, status {layer['status']})"
    )


def render_llms(root: Path) -> str:
    stats = layer_stats(root)
    schedule = update_schedule(root)
    for profile in PROFILES:
        _require(root, profile["path"])
    lines: List[str] = [
        "# DNS Blocking",
        "",
        "> Public DNS blocklists and RPZ feeds for Pi-hole, AdGuard Home, Unbound, "
        "NextDNS, and other DNS filtering setups.",
        "",
        f"Canonical repository: {REPO_URL}",
        "",
        "Generated by `scripts/generate_docs.py` from the validation reports in this",
        "tree; do not edit by hand. Counts below are the published ones.",
        "",
        "## What this project is",
        "",
        "- A multi-output DNS blocking repository with standard hosts lists, "
        "exact-host security lists, RPZ files, and optional hardening layers.",
        "- A one-stop source for phishing, malware, scam, tracking, adult, dating, "
        "social, streaming, gaming, DNS bypass, privacy, torrent, piracy, and "
        "similar DNS block categories.",
        "- A generated repository with validation, source policies, and automated "
        "updates.",
        "",
        "## Output size",
        "",
    ]
    lines += [_size_line(layer["id"], stats) for layer in REPORTED_LAYERS]
    lines += [
        "",
        "## Best starting points",
        "",
    ]
    for profile in PROFILES:
        lines.append(f"- {profile['name']}: {RAW_URL}/{profile['path']}")
    lines += [
        "",
        "## Key docs",
        "",
        f"- Root README: {REPO_URL}/blob/main/README.md",
    ]
    for layer in REPORTED_LAYERS:
        lines.append(
            f"- {layer['title']} layer: {REPO_URL}/blob/main/{layer['readme']}"
        )
    for layer in OPTIONAL_LAYERS:
        for doc in layer["docs"]:  # type: ignore[union-attr]
            lines.append(f"- {doc['label']}: {REPO_URL}/blob/main/{doc['path']}")
    lines += [
        "",
        "## Machine-readable files",
        "",
        f"- Full project summary: {REPO_URL}/blob/main/{OUTPUT_FILES['llms_full']}",
        f"- Structured repo index: {REPO_URL}/blob/main/{OUTPUT_FILES['repo_index']}",
    ]
    for layer in REPORTED_LAYERS:
        lines.append(
            f"- {layer['title']} validation report: "
            f"{REPO_URL}/blob/main/{layer['report']}"
        )
    lines += [
        "",
        "## Update cadence",
        "",
        f"- services: {schedule['services']}",
        f"- hardening: {schedule['hardening']}",
        f"- active impersonation review: {schedule['active_impersonation']}",
        "",
        "## Search keywords",
        "",
    ]
    lines += [f"- {keyword}" for keyword in KEYWORDS]
    return "\n".join(lines) + "\n"


def render_llms_full(root: Path) -> str:
    stats = layer_stats(root)
    schedule = update_schedule(root)
    for profile in PROFILES:
        _require(root, profile["path"])
    for layer in REPORTED_LAYERS:
        _require(root, layer["readme"])
    lines: List[str] = [
        "# DNS Blocking",
        "",
        "> Public DNS blocklists, exact-host security feeds, RPZ policies, and "
        "optional hardening outputs for DNS filtering platforms.",
        "",
        f"Canonical repository: {REPO_URL}",
        "",
        "Generated by `scripts/generate_docs.py` from the validation reports in this",
        "tree; do not edit by hand.",
        "",
        "## Overview",
        "",
        "DNS Blocking is a generated repository of DNS blocklists designed to be "
        "usable across common self-hosted DNS filtering stacks.",
        "",
        "Primary targets:",
        "",
        "- Pi-hole",
        "- AdGuard Home",
        "- Unbound with RPZ",
        "- NextDNS custom blocklists",
        "- Other resolvers or clients that accept hosts-style or RPZ-style DNS "
        "blocking feeds",
        "",
        "The repository is meant to be a one-stop source instead of requiring users "
        "to combine many unrelated public lists by hand.",
        "",
        "## Output size",
        "",
        "Totals as published by the current validation reports:",
        "",
    ]
    lines += [_size_line(layer["id"], stats) for layer in REPORTED_LAYERS]
    lines += [""]
    for layer in REPORTED_LAYERS:
        layer_stats_ = stats[layer["id"]]
        if layer_stats_["files"] == 0:
            continue
        lines.append(f"### {layer['title']} categories")
        lines.append("")
        unit_header = "RPZ rules" if layer["unit"] == "RPZ rules" else layer["unit"].capitalize()
        lines.append(f"| Category | Files | {unit_header} |")
        lines.append("|---|---|---|")
        for name, group in layer_stats_["groups"].items():
            lines.append(
                f"| {name} | {_fmt(group['files'])} | {_fmt(group['domains'])} |"
            )
        lines.append("")
    lines += [
        "## Output layers",
        "",
    ]
    for layer in REPORTED_LAYERS:
        layer_stats_ = stats[layer["id"]]
        lines += [
            f"### {layer['title']}",
            "",
            f"Path: `{layer['path']}/`",
            "",
            "Purpose:",
            "",
            f"- {layer['description']}",
            "",
            "Start here:",
            "",
            f"- `{layer['start_here']}`",
            "",
            "Categories:",
            "",
        ]
        lines += [f"- {name}" for name in layer_stats_["categories"]]
        lines += [
            "",
            "Docs:",
            "",
            f"- {REPO_URL}/blob/main/{layer['readme']}",
            "",
        ]
    for layer in OPTIONAL_LAYERS:
        outputs = list(layer["outputs"])  # type: ignore[arg-type]
        lines += [
            f"### {layer['title']}",
            "",
            f"Path: `{layer['path']}/`",
            "",
            "Purpose:",
            "",
            f"- {layer['description']}",
            "",
        ]
        if outputs:
            lines += ["Main outputs:", ""]
            lines += [f"- `{output}`" for output in outputs]
            lines += [""]
        lines += ["Docs:", ""]
        lines += [
            f"- {REPO_URL}/blob/main/{doc['path']}"  # type: ignore[union-attr]
            for doc in layer["docs"]
        ]
        lines += [""]
    lines += [
        "## Recommended profiles",
        "",
    ]
    for profile in PROFILES:
        lines += [
            f"### {profile['name']}",
            "",
            f"- Path: `{profile['path']}`",
            f"- Best for: {profile['best_for']}",
            f"- Focus: {profile['focus']}",
            "",
        ]
    lines += [
        "## Trust and quality model",
        "",
        "The repository is not a raw dump of upstream feeds. It applies "
        "repository-side controls before publishing outputs.",
        "",
        "Those controls include:",
        "",
        "- Public Suffix List-aware domain normalization",
        "- Source policy filtering for shared infrastructure and known noisy matches",
        "- Separate output layers for registrable-domain, exact-host, and RPZ use cases",
        "- Generated validation reports for services, security, and RPZ outputs",
        "- Optional hardening layers kept separate from default home-safe lists",
        "",
        "Key files:",
        "",
        "- `scripts/generator.py`",
        "- `scripts/validate_lists.py`",
        "- `scripts/source_policies.json`",
        f"- `{REPORTED_LAYERS[0]['report']}`",
        f"- `{REPORTED_LAYERS[1]['report']}`",
        f"- `{REPORTED_LAYERS[2]['report']}`",
        "- `scripts/generate_docs.py`",
        "",
        "## Update cadence",
        "",
        f"- Services update workflow: {schedule['services'].lower()}",
        f"- Hardening DNSTwist workflow: {schedule['hardening'].lower()}",
        f"- Active impersonation review workflow: "
        f"{schedule['active_impersonation'].lower()}",
        "",
        "Workflow files:",
        "",
    ]
    lines += [f"- `.github/workflows/{entry['workflow']}`" for entry in SCHEDULE_WORKFLOWS]
    lines += [
        "",
        "## Search intent and keywords",
        "",
        "Useful phrases for this project include:",
        "",
    ]
    lines += [f"- {keyword}" for keyword in KEYWORDS]
    lines += [
        "",
        "## Structured repo index",
        "",
        "For a machine-readable JSON summary, use:",
        "",
        f"- `{OUTPUT_FILES['repo_index']}`",
    ]
    return "\n".join(lines) + "\n"


def build_repo_index(root: Path) -> dict:
    stats = layer_stats(root)
    schedule = update_schedule(root)
    layers: Dict[str, dict] = {}
    for layer in REPORTED_LAYERS:
        layer_stats_ = stats[layer["id"]]
        layers[layer["id"]] = {
            "description": layer["description"],
            "readme": layer["readme"],
            "quality_report": layer["report"],
            "categories": layer_stats_["categories"],
            "stats": {
                "files": layer_stats_["files"],
                layer_stats_["unit"].replace(" ", "_"): layer_stats_["domains"],
                "status": layer_stats_["status"],
                "report_generated_at": layer_stats_["generated_at"],
            },
        }
    for layer in OPTIONAL_LAYERS:
        entry: Dict[str, object] = {
            "description": layer["description"],
            "readme": layer["readme"],
        }
        for output in layer["outputs"]:  # type: ignore[union-attr]
            entry[str(output).rsplit("/", 1)[-1].rsplit(".", 1)[0]] = output
        layers[str(layer["id"])] = entry
    return {
        "name": "DNS Blocking",
        "repository": REPO_URL,
        "summary": (
            "Public DNS blocklists, exact-host security feeds, RPZ policies, and "
            "optional hardening outputs for Pi-hole, AdGuard Home, Unbound, "
            "NextDNS, and similar DNS filtering setups."
        ),
        "generated_by": "scripts/generate_docs.py",
        "keywords": list(KEYWORDS),
        "suggested_github_topics": list(GITHUB_TOPICS),
        "targets": [
            "Pi-hole",
            "AdGuard Home",
            "Unbound",
            "NextDNS",
            "Other hosts-style or RPZ-capable DNS filters",
        ],
        "machine_readable_docs": dict(OUTPUT_FILES),
        "recommended_profiles": [
            {
                "id": profile["id"],
                "name": profile["name"],
                "layer": profile["layer"],
                "path": profile["path"],
                "raw_url": f"{RAW_URL}/{profile['path']}",
                "best_for": profile["best_for"],
            }
            for profile in PROFILES
        ],
        "layers": layers,
        "update_schedule": dict(schedule),
    }


def render_repo_index(root: Path) -> str:
    return json.dumps(build_repo_index(root), indent=2) + "\n"


def generate(root: Path = REPO_ROOT) -> Dict[Path, str]:
    """Return every generated document keyed by absolute path."""
    return {
        root / OUTPUT_FILES["llms"]: render_llms(root),
        root / OUTPUT_FILES["llms_full"]: render_llms_full(root),
        root / OUTPUT_FILES["repo_index"]: render_repo_index(root),
    }


def write_documents(root: Path = REPO_ROOT) -> List[Path]:
    written: List[Path] = []
    for path, content in generate(root).items():
        path.write_text(content, encoding="utf-8")
        written.append(path)
    return written


def stale_documents(root: Path = REPO_ROOT) -> List[Path]:
    """Return the documents whose on-disk content differs from the generated one."""
    stale: List[Path] = []
    for path, content in generate(root).items():
        try:
            current = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            stale.append(path)
            continue
        if current != content:
            stale.append(path)
    return stale


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate llms.txt, llms-full.txt and repo-index.json from the tree."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="do not write; exit 1 if any generated document is stale",
    )
    parser.add_argument(
        "--root",
        default=str(REPO_ROOT),
        help="repository root to read from and write to (default: script parent)",
    )
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    try:
        if args.check:
            stale = stale_documents(root)
            for path in stale:
                print(f"stale: {path.relative_to(root)}", file=sys.stderr)
            if stale:
                print(
                    "run: python3 scripts/generate_docs.py", file=sys.stderr
                )
                return 1
            print("machine-readable docs are current")
            return 0
        for path in write_documents(root):
            print(f"wrote {path.relative_to(root)}")
    except DocGenerationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
