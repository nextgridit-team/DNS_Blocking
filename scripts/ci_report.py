#!/usr/bin/env python3
"""Publish a per-run build summary and keep one tracking issue open on failure.

A scheduled run that fails leaves no trace anyone reads: the run history is a
list of red rows, the badge still renders the last success, and 46 days of dead
pipeline looked exactly like a working one. This helper turns the generator's
run report into a job summary (``$GITHUB_STEP_SUMMARY``) and, when a publisher
fails, opens or refreshes a single issue naming the sources that broke.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


ISSUE_TITLE_PREFIX = "Scheduled pipeline failure:"
ISSUE_LABELS = ("p0", "area:ci")

STATUS_ORDER = {"failed": 0, "skipped": 1, "ok": 2}

#: Injected in tests so body rendering and issue de-duplication are checked
#: without touching the GitHub API.
GhRunner = Callable[..., "subprocess.CompletedProcess"]


def run_gh(args: Sequence[str], stdin: Optional[str] = None) -> "subprocess.CompletedProcess":
    """Run one gh command, letting it read GH_TOKEN from the environment."""
    return subprocess.run(
        ["gh", *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )


def load_summary(path: Optional[str]) -> Optional[Dict[str, Any]]:
    """Read the generator's run report, if this run wrote one."""
    if not path:
        return None
    summary_path = Path(path)
    if not summary_path.exists():
        return None
    try:
        payload = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _sources(summary: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not summary:
        return []
    sources = summary.get("sources") or []
    return [item for item in sources if isinstance(item, dict)]


def _counts(summary: Optional[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"ok": 0, "failed": 0, "skipped": 0}
    for source in _sources(summary):
        status = source.get("status") or "ok"
        counts[status] = counts.get(status, 0) + 1
    return counts


def _detail(source: Dict[str, Any]) -> str:
    reason = source.get("reason") or source.get("url") or ""
    return str(reason).replace("|", "\\|").replace("\n", " ")


def render_summary(summary: Optional[Dict[str, Any]], generated_at: Optional[str] = None) -> str:
    """Render the markdown job summary for one build run."""
    lines: List[str] = ["## Blocklist build summary", ""]

    if summary is None:
        lines.append(
            "No per-source run report was produced, so this run has no source counts. "
            "The workflow step that failed is the evidence."
        )
        lines.append("")
        return "\n".join(lines)

    status = summary.get("status") or "ok"
    counts = _counts(summary)
    stamp = summary.get("generated_at") or generated_at or "unknown"
    lines.append(f"- Status: **{status}**")
    lines.append(f"- Generated: {stamp}")
    lines.append(
        f"- Sources: {counts.get('ok', 0)} ok, {counts.get('failed', 0)} failed, "
        f"{counts.get('skipped', 0)} skipped"
    )
    error = summary.get("error")
    if error:
        lines.append(f"- Error: {error}")
    lines.append("")

    rows = sorted(
        _sources(summary),
        key=lambda item: (STATUS_ORDER.get(item.get("status") or "ok", 9), str(item.get("service"))),
    )
    if rows:
        lines.append("| Source | Group | Status | Entries | Detail |")
        lines.append("| --- | --- | --- | --- | --- |")
        for source in rows:
            lines.append(
                "| {service} | {group} | {status} | {entries} | {detail} |".format(
                    service=source.get("service") or "?",
                    group=source.get("group") or "-",
                    status=source.get("status") or "ok",
                    entries=source.get("entries") if source.get("entries") is not None else "-",
                    detail=_detail(source),
                )
            )
        lines.append("")

    return "\n".join(lines)


def source_fingerprint(summary: Optional[Dict[str, Any]]) -> str:
    """Stable fingerprint of what failed, so repeat failures do not spam."""
    failed = [
        f"{item.get('service')}:{item.get('reason')}"
        for item in _sources(summary)
        if (item.get("status") or "ok") == "failed"
    ]
    return "|".join(sorted(failed)) or "no-source-detail"


def render_issue_body(
    summary: Optional[Dict[str, Any]],
    workflow: str,
    run_url: Optional[str],
    conclusion: str = "failure",
) -> str:
    """Render the tracking-issue body naming what broke in this run."""
    counts = _counts(summary)
    failed = [item for item in _sources(summary) if (item.get("status") or "ok") == "failed"]

    lines = [
        f"The `{workflow}` run finished **{conclusion}**.",
        "",
    ]
    if run_url:
        lines.append(f"Run: {run_url}")
        lines.append("")

    if failed:
        lines.append(f"Failing sources ({len(failed)}):")
        for source in failed:
            name = source.get("service") or source.get("url") or "unknown"
            reason = source.get("reason") or "no reason recorded"
            lines.append(f"- `{name}` — {reason}")
        lines.append("")
    elif summary is not None:
        lines.append("No individual source failed; the run stopped after the source stage.")
        lines.append("")
    else:
        lines.append(
            "No per-source run report was produced. Check the failing step in the run log."
        )
        lines.append("")

    if summary is not None:
        lines.append(
            f"Sources: {counts.get('ok', 0)} ok, {counts.get('failed', 0)} failed, "
            f"{counts.get('skipped', 0)} skipped."
        )
        lines.append("")

    lines.extend(
        [
            "This issue is kept open and re-commented by later failures of the same "
            "workflow; close it once a run succeeds.",
            "",
            f"<!-- dnsb-failure-tracking sources={source_fingerprint(summary)} -->",
        ]
    )
    return "\n".join(lines)


def _already_commenting(
    number: int,
    repo: str,
    body: str,
    runner: GhRunner,
) -> bool:
    """True when the latest comment already reports the same failing sources."""
    fingerprint = source_fingerprint_line(body)
    if not fingerprint:
        return False
    viewed = runner(["issue", "view", str(number), "--repo", repo, "--json", "comments"])
    if viewed.returncode != 0:
        return False
    try:
        payload = json.loads(viewed.stdout or "{}")
    except json.JSONDecodeError:
        return False
    comments = payload.get("comments") or []
    if not comments:
        return False
    last = comments[-1] if isinstance(comments[-1], dict) else {}
    return fingerprint in (last.get("body") or "")


def source_fingerprint_line(body: str) -> str:
    """Extract the fingerprint marker from a rendered issue comment."""
    for line in body.splitlines():
        if line.startswith("<!-- dnsb-failure-tracking sources="):
            return line
    return ""


def open_or_update_issue(
    workflow: str,
    repo: str,
    summary: Optional[Dict[str, Any]],
    run_url: Optional[str] = None,
    conclusion: str = "failure",
    runner: GhRunner = run_gh,
) -> Tuple[str, Optional[int]]:
    """Comment on the workflow's open tracking issue, or open one.

    Returns ``(action, issue_number)`` where action is ``"commented"``,
    ``"created"`` or ``"error"``.
    """
    title = f"{ISSUE_TITLE_PREFIX} {workflow}"
    body = render_issue_body(summary, workflow, run_url, conclusion)

    listed = runner(
        [
            "issue",
            "list",
            "--repo",
            repo,
            "--state",
            "open",
            "--search",
            f'"{title}" in:title',
            "--json",
            "number,title",
        ]
    )
    if listed.returncode != 0:
        print(f"gh issue list failed: {listed.stderr.strip()}", file=sys.stderr)
        return "error", None

    try:
        existing = json.loads(listed.stdout or "[]")
    except json.JSONDecodeError:
        print("gh issue list returned malformed JSON", file=sys.stderr)
        return "error", None

    for issue in existing:
        if isinstance(issue, dict) and issue.get("title") == title:
            number = int(issue["number"])
            if _already_commenting(number, repo, body, runner):
                return "unchanged", number
            commented = runner(
                ["issue", "comment", str(number), "--repo", repo, "--body-file", "-"],
                body,
            )
            if commented.returncode != 0:
                print(f"gh issue comment failed: {commented.stderr.strip()}", file=sys.stderr)
                return "error", number
            return "commented", number

    created = runner(
        [
            "issue",
            "create",
            "--repo",
            repo,
            "--title",
            title,
            "--body-file",
            "-",
            *[arg for label in ISSUE_LABELS for arg in ("--label", label)],
        ],
        body,
    )
    if created.returncode != 0:
        print(f"gh issue create failed: {created.stderr.strip()}", file=sys.stderr)
        return "error", None

    number = None
    for token in (created.stdout or "").split():
        if token.startswith("http") and token.rstrip("/").split("/")[-1].isdigit():
            number = int(token.rstrip("/").split("/")[-1])
    return "created", number


def _append(output: Optional[str], text: str) -> None:
    if output:
        with Path(output).open("a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    else:
        print(text)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("summary", "issue"))
    parser.add_argument(
        "--summary-file",
        default=os.environ.get("DNSB_RUN_SUMMARY"),
        help="generator run report (default: $DNSB_RUN_SUMMARY)",
    )
    parser.add_argument(
        "--output",
        help="append the rendered summary here (e.g. $GITHUB_STEP_SUMMARY)",
    )
    parser.add_argument("--workflow", default=os.environ.get("GITHUB_WORKFLOW"))
    parser.add_argument("--run-url")
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY"),
        help="OWNER/REPO (default: $GITHUB_REPOSITORY)",
    )
    parser.add_argument("--conclusion", default="failure")
    args = parser.parse_args(argv)

    summary = load_summary(args.summary_file)

    if args.command == "summary":
        _append(args.output, render_summary(summary))
        return 0

    if not args.workflow or not args.repo:
        print("issue mode needs --workflow and --repo (or GITHUB_WORKFLOW/GITHUB_REPOSITORY)", file=sys.stderr)
        return 2

    action, number = open_or_update_issue(
        args.workflow,
        args.repo,
        summary,
        run_url=args.run_url,
        conclusion=args.conclusion,
    )
    if action == "error":
        return 1
    print(f"{action} tracking issue {number if number is not None else '(unknown)'} for {args.workflow}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
