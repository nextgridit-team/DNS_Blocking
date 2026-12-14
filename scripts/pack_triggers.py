#!/usr/bin/env python3
"""Measure the pack-growth triggers in ``PUBLISHING_POLICY.md``.

``PUBLISHING_POLICY.md`` asks, under "Revisit triggers", whether the pack has
crossed 1.5 GiB and whether a single generated path is "costing more than 5 MiB of
pack per daily version". The recipe printed beside it answers that with
``git verify-pack`` per-object sizes, which cannot: verify-pack reports each
object's *delta* against whichever base the repacker picked, so three consecutive
daily versions of the same 26.5 MiB file read 9.13 MiB, 0.01 MiB and 0.00 MiB
(#160). The figure moves with the clone's repack history, not with the feed.

What the trigger asks is how much the repository's pack grows per build. That is
measurable directly and read-only: pack exactly the objects reachable from a given
build —

    git rev-list --objects <commit> | git pack-objects --stdout --quiet | wc -c

— and difference consecutive builds. The result is a property of the commit, not
of the local clone, so it is the same number on any machine holding the history:

    $ python3 scripts/pack_triggers.py --path services/recommended/family.txt
    total pack            891.5 MiB   (trigger 1536.0 MiB)
    largest tracked file   26.6 MiB   services/recommended/family.txt (trigger 40.0 MiB)
    per-build growth, newest 3 build(s) of services/recommended/family.txt:
      2026-12-13 22:02  f302450c7d     879.4 MiB
      2026-12-14 02:53  1e8270667b     887.6 MiB       +8.2 MiB
      2026-12-14 03:34  2bd78c9ef9     891.5 MiB       +3.9 MiB
    mean per build           6.1 MiB   (trigger 5.0 MiB)
    verdict: trigger tripped — mean growth 6.1 MiB/build > 5.0 MiB over 2 build(s)
    measured at cd6d3a43a7

The repository is only read: no checkout is moved, no ref created, nothing pruned.
Thresholds default to the figures the policy states, and
``tests/test_pack_triggers.py`` reads them back out of the policy text so the tool
and the page cannot drift apart.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

MIB = 1024 * 1024

#: The three figures ``PUBLISHING_POLICY.md`` states as revisit triggers. The test
#: reads them back out of the policy so a change on either side fails rather than
#: leaving the tool comparing a threshold nobody published.
#: The generated path the policy's per-version trigger names.
TRACKED_PATH = "services/recommended/family.txt"

PACK_TRIGGER_MIB = 1.5 * 1024  # 1.5 GiB
PER_BUILD_TRIGGER_MIB = 5.0
FILE_TRIGGER_MIB = 40.0


class GitError(RuntimeError):
    pass


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True
    )
    if result.returncode != 0:
        raise GitError(f"git {' '.join(args)} in {repo} failed: {result.stderr.strip()}")
    return result.stdout


def packed_size_bytes(repo: Path, commit: str) -> int:
    """Bytes of a full pack of everything reachable from ``commit``.

    Streamed rather than captured: a real repository packs to hundreds of MiB.
    """
    listing = subprocess.run(
        ["git", "-C", str(repo), "rev-list", "--objects", commit],
        capture_output=True, check=True,
    )
    assert listing.stdout is not None
    packer = subprocess.Popen(
        ["git", "-C", str(repo), "pack-objects", "--stdout", "--quiet"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    total = 0
    stdin, stdout, stderr = packer.stdin, packer.stdout, packer.stderr
    assert stdin is not None and stdout is not None and stderr is not None
    try:
        stdin.write(listing.stdout)
        stdin.close()
        while True:
            chunk = stdout.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
        error = stderr.read()
        if packer.wait() != 0:
            raise GitError(f"pack-objects failed: {error.decode(errors='replace')}")
    finally:
        for stream in (stdout, stderr):
            stream.close()
    return total


def largest_tracked_file(repo: Path, commit: str) -> tuple:
    """The biggest blob in ``commit``'s tree, by the ``git ls-tree -r -l`` size."""
    best = ("", 0)
    for line in git(repo, "ls-tree", "-r", "-l", commit).splitlines():
        meta, _, path = line.partition("\t")
        fields = meta.split()
        if len(fields) < 4 or not path:
            continue
        try:
            size = int(fields[3])
        except ValueError:
            continue  # a submodule entry carries a commit id where a size would be
        if size > best[1]:
            best = (path, size)
    return best


def build_commits(repo: Path, path: str, limit: int, commit: str = "HEAD") -> list:
    """The most recent commits reachable from ``commit`` that changed ``path``."""
    out = git(repo, "log", "--format=%H %ct", "-n", str(max(limit, 1)), commit, "--", path)
    rows = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2:
            rows.append((parts[0], int(parts[1])))
    return sorted(rows, key=lambda row: row[1])


def measure(repo: Path, path: str, limit: int, commit: str = "HEAD") -> dict:
    """Pack size at ``commit``, its largest tracked file, and the last builds' costs."""
    head = git(repo, "rev-parse", commit).strip()
    rows = [
        (build, epoch, packed_size_bytes(repo, build) / MIB)
        for build, epoch in build_commits(repo, path, limit, head)
    ]
    return {
        "head": head,
        "total": packed_size_bytes(repo, head) / MIB,
        "largest": largest_tracked_file(repo, head),
        "builds": rows,
    }


def commit_stamp(repo: Path, commit: str) -> str:
    return git(repo, "log", "-1", "--format=%ci", commit).strip()[:16]


def build_report(args, measured: dict) -> tuple:
    """The report text, and the trigger descriptions that tripped."""
    total, largest, builds = measured["total"], measured["largest"], measured["builds"]
    lines = [
        f"total pack            {total:8.1f} MiB   "
        f"(trigger {args.pack_trigger_mib:.1f} MiB)",
        f"largest tracked file  {largest[1] / MIB:8.1f} MiB   "
        f"{largest[0]} (trigger {args.file_trigger_mib:.1f} MiB)",
    ]
    deltas = []
    if builds:
        lines.append(f"per-build growth, newest {len(builds)} build(s) of {args.path}:")
        previous = None
        for commit, _epoch, pack in builds:
            delta = "" if previous is None else f"   {pack - previous:+8.1f} MiB"
            if previous is not None:
                deltas.append(pack - previous)
            lines.append(
                f"  {commit_stamp(args.repo, commit)}  {commit[:10]}  {pack:8.1f} MiB{delta}"
            )
            previous = pack
        mean = sum(deltas) / len(deltas) if deltas else 0.0
        lines.append(
            f"mean per build        {mean:8.1f} MiB   "
            f"(trigger {args.per_build_trigger_mib:.1f} MiB)"
        )
    else:
        mean = 0.0
        lines.append(f"per-build growth      (no commits touch {args.path})")

    tripped = []
    if total > args.pack_trigger_mib:
        tripped.append(f"total pack {total:.1f} MiB > {args.pack_trigger_mib:.1f} MiB")
    if largest[1] / MIB > args.file_trigger_mib:
        tripped.append(
            f"{largest[0]} is {largest[1] / MIB:.1f} MiB > {args.file_trigger_mib:.1f} MiB"
        )
    if deltas and mean > args.per_build_trigger_mib:
        tripped.append(
            f"mean growth {mean:.1f} MiB/build > {args.per_build_trigger_mib:.1f} MiB "
            f"over {len(deltas)} build(s)"
        )
    verdict = (
        ("trigger tripped — " + "; ".join(tripped)) if tripped
        else "no revisit trigger tripped"
    )
    lines.append(f"verdict: {verdict}")
    lines.append(f"measured at {measured['head'][:10]}")
    return "\n".join(lines), tripped


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=".", help="repository to measure (read only)")
    parser.add_argument("--commit", default="HEAD",
                        help="commit to measure (name origin/main to measure the "
                             "published tree whatever the local checkouts point at)")
    parser.add_argument("--path", default=TRACKED_PATH,
                        help="generated path whose per-build cost the policy tracks")
    parser.add_argument("--builds", type=int, default=3,
                        help="how many recent builds of --path to pack")
    parser.add_argument("--pack-trigger-mib", type=float, default=PACK_TRIGGER_MIB)
    parser.add_argument("--per-build-trigger-mib", type=float,
                        default=PER_BUILD_TRIGGER_MIB)
    parser.add_argument("--file-trigger-mib", type=float, default=FILE_TRIGGER_MIB)
    parser.add_argument("--strict", action="store_true",
                        help="exit 1 when a trigger trips")
    args = parser.parse_args(argv)
    args.repo = Path(args.repo).resolve()

    if not (args.repo / ".git").exists():
        print(f"not a git work tree: {args.repo}", file=sys.stderr)
        return 2

    try:
        measured = measure(args.repo, args.path, args.builds, args.commit)
    except (GitError, subprocess.CalledProcessError, OSError) as error:
        print(f"pack_triggers: {error}", file=sys.stderr)
        return 2

    report, tripped = build_report(args, measured)
    print(report)
    return 1 if (tripped and args.strict) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
