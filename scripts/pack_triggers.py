#!/usr/bin/env python3
"""Measure the pack-growth triggers in ``PUBLISHING_POLICY.md``.

``PUBLISHING_POLICY.md`` asks, under "Revisit triggers", whether the pack has
crossed 1.5 GiB and whether a single generated path is "costing more than 5 MiB of
pack per daily version". Its printed recipe answers the second question with
``git verify-pack`` on the clone's own ``.git/objects/pack/*.idx``, and that number
does not describe the build. Two things move it instead of the feeds:

* ``verify-pack`` reports each object's **delta against whichever base the
  repacker chose**, so three consecutive versions of the same 26.5 MiB file read
  9.13 MiB, 0.01 MiB and 0.00 MiB (#160);
* the pack the clone holds is whatever its repacker decided, and ``pack-objects``
  **reuses existing deltas** when given a chance, so the same commit packs to
  931.7 MB in a long-lived local clone, 991.4 MB in a fresh clone and 1094 MiB in
  a third (measured 2026-12-14) — a spread wide enough to flip the trigger.

This script therefore builds the pack it measures, rather than reading whatever
pack happens to be on disk:

    git rev-list --objects <commit> |
      git -c pack.threads=1 pack-objects --quiet --no-reuse-delta --index-version=2 <dir>/pack

``--no-reuse-delta`` recomputes every delta from scratch and ``pack.threads=1``
removes the thread-count sensitivity, so the pack is a function of the commit
rather than of the clone's history of repacks. Then:

* the pack's own size is the pack cost of that commit;
* each version of the tracked file, looked up in that fresh pack, has one stored
  size — and the mean of the last three is the "MiB of pack per daily version"
  the policy's trigger names.

Measured on ``origin/main`` at ``cd6d3a43a7``, in the 15-pack worktree this was
written in:

    fresh pack (delta-recomputed)     243.0 MiB   (trigger 1536.0 MiB)
    clone size-pack                  1883.2 MiB   git count-objects -v, 15 packs — not comparable to the trigger, see below
    largest tracked file              26.7 MiB   services/recommended/aggressive.txt (trigger 40.0 MiB)
    per-version pack cost of services/recommended/family.txt (newest 3):
      2026-12-13 17:02  f302450c7d    0.0 MiB stored
      2026-12-14 02:53  1e8270667b    0.4 MiB stored
      2026-12-14 03:34  2bd78c9ef9    0.0 MiB stored
    mean per version                   0.1 MiB   (trigger 5.0 MiB)
    size trigger: not evaluated — this repository holds 15 packs, so size-pack summarises its repack history; run the check in a full clone repacked by `git gc`
    verdict: no revisit trigger tripped
    measured at cd6d3a43a7

The policy's size trigger is ``size-pack`` above 1.5 GiB *after ``git gc`` on a
full clone*, and that measurement is the one the tool will not fake: a fresh clone
of the same commit reports 957.9 MiB there (891.5 MiB once ``git gc`` repacks it),
so a multi-pack worktree's 1883.2 MiB describes fifteen packs of repack history,
not the published figure. The tool prints it and declines to compare.

``family.txt`` deltifies almost completely against its neighbours, which is why
26.5 MiB versions store in tenths of a MiB and why the delta size of one version
tells you nothing about the cost of the next.

Repacking this history takes about six minutes; that is the price of a number
that survives being re-run on another machine. Two independent clones of
``cd6d3a43a7`` measured 243.0 MiB and 242.6 MiB (0.16% apart) with identical
per-version rows, where reuse-on packing of the same commit differed by 6%.
``family.txt``'s stored size is still a property of the pack it is read from — the
figures above come from a pack this tool built, and from no other. The repository
is only read.
Thresholds default to the figures the policy states, and
``tests/test_pack_triggers.py`` reads them back out of the policy text.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

MIB = 1024 * 1024

#: The generated path the policy's per-version trigger names.
TRACKED_PATH = "services/recommended/family.txt"

#: The three figures ``PUBLISHING_POLICY.md`` states as revisit triggers. The test
#: reads them back out of the policy so a change on either side fails rather than
#: leaving the tool comparing a threshold nobody published.
PACK_TRIGGER_MIB = 1.5 * 1024  # 1.5 GiB
PER_VERSION_TRIGGER_MIB = 5.0
FILE_TRIGGER_MIB = 40.0

#: Repo settings for the measured pack. Reusing deltas makes the number a property
#: of the clone: with reuse on, one commit of this repository packed to 931.7 MB in
#: a long-lived local clone and 991.4 MB in a fresh one (2026-12-14), because each
#: clone kept the deltas its own repacker chose. Threads move the figure too, so
#: both settings are pinned here and asserted by the test suite.
PACK_CONFIG = ("-c", "pack.threads=1")
PACK_ARGS = ("--quiet", "--no-reuse-delta", "--index-version=2")


class GitError(RuntimeError):
    pass


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True
    )
    if result.returncode != 0:
        raise GitError(f"git {' '.join(args)} in {repo} failed: {result.stderr.strip()}")
    return result.stdout or ""


def write_fresh_pack(repo: Path, commit: str, directory: Path) -> tuple:
    """Pack everything reachable from ``commit`` into ``directory``.

    Returns ``(pack bytes, {blob sha: stored bytes})``. Streamed rather than
    captured: a real repository packs to hundreds of MiB.
    """
    listing = subprocess.run(
        ["git", "-C", str(repo), "rev-list", "--objects", commit],
        capture_output=True, check=True,
    )
    assert listing.stdout is not None
    packer = subprocess.Popen(
        ["git", "-C", str(repo), *PACK_CONFIG, "pack-objects", *PACK_ARGS,
         str(directory / "pack")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    assert packer.stdin is not None and packer.stdout is not None
    try:
        packer.stdin.write(listing.stdout)
        packer.stdin.close()
        name = packer.stdout.read().decode().strip()
        error = packer.stderr.read() if packer.stderr else b""
        if packer.wait() != 0:
            raise GitError(f"pack-objects failed: {error.decode(errors='replace')}")
    finally:
        for stream in (packer.stdout, packer.stderr):
            if stream is not None:
                stream.close()
    pack = directory / f"pack-{name}.pack"
    index = directory / f"pack-{name}.idx"
    if not pack.exists() or not index.exists():
        raise GitError(f"pack-objects wrote no pack/index in {directory}")

    stored = {}
    for line in git(repo, "verify-pack", "-v", str(index)).splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[1] == "blob":
            stored[fields[0]] = int(fields[3])
    return pack.stat().st_size, stored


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


def clone_pack_state(repo: Path) -> tuple:
    """``git count-objects -v``'s ``size-pack`` (bytes) and ``packs`` (count).

    The policy's first trigger is ``size-pack`` above 1.5 GiB *after ``git gc`` on
    a full clone*, i.e. with the whole history in one pack. That finiteness is the
    whole point: ``size-pack`` is not a property of the commit. On ``cd6d3a43a7``
    it reads 980,882 KiB (957.9 MiB) in a fresh clone, 891.5 MiB in that clone
    after ``git gc``, and 1,928,432 KiB (1883.2 MiB) in a worktree carrying fifteen
    packs. So this reports the figure and how many packs it summarises, and the
    caller refuses to compare a multi-pack number against the trigger.
    """
    size_pack = packs = None
    for line in git(repo, "count-objects", "-v").splitlines():
        name, _, value = line.partition(": ")
        if name == "size-pack":
            size_pack = int(value) * 1024
        elif name == "packs":
            packs = int(value)
    if size_pack is None or packs is None:
        raise GitError(f"git count-objects -v in {repo} reported no size-pack/packs")
    return size_pack, packs


def measure(repo: Path, path: str, limit: int, commit: str = "HEAD",
            keep: bool = False) -> dict:
    """Pack ``commit`` afresh and read the trigger's figures out of that pack."""
    head = git(repo, "rev-parse", commit).strip()
    directory = Path(tempfile.mkdtemp(prefix="pack-triggers-"))
    try:
        total, stored = write_fresh_pack(repo, head, directory)
        if keep:
            print(f"pack kept in {directory}", file=sys.stderr)
        versions = []
        for build, epoch in build_commits(repo, path, limit, head):
            try:
                blob = git(repo, "rev-parse", f"{build}:{path}").strip()
            except GitError:
                continue  # the path was removed in this build
            if blob in stored:
                versions.append((build, epoch, stored[blob]))
        size_pack, packs = clone_pack_state(repo)
        return {
            "head": head,
            "total": total,
            "size_pack": size_pack,
            "packs": packs,
            "largest": largest_tracked_file(repo, head),
            "versions": versions,
        }
    finally:
        if not keep:
            shutil.rmtree(directory, ignore_errors=True)


def commit_stamp(repo: Path, commit: str) -> str:
    return git(repo, "log", "-1", "--format=%ci", commit).strip()[:16]


def build_report(args, measured: dict) -> tuple:
    """The report text, and the trigger descriptions that tripped."""
    total, largest, versions = (
        measured["total"], measured["largest"], measured["versions"]
    )
    size_pack, packs = measured["size_pack"], measured["packs"]
    size_pack_line = (
        f"clone size-pack                {size_pack / MIB:8.1f} MiB   "
        f"git count-objects -v, {packs} pack{'s' if packs != 1 else ''}"
    )
    if packs == 1:
        size_pack_line += f" (trigger {args.pack_trigger_mib:.1f} MiB)"
    else:
        size_pack_line += " — not comparable to the trigger, see below"
    lines = [
        f"fresh pack (delta-recomputed)  {total / MIB:8.1f} MiB   "
        f"(trigger {args.pack_trigger_mib:.1f} MiB)",
        size_pack_line,
        f"largest tracked file          {largest[1] / MIB:8.1f} MiB   "
        f"{largest[0]} (trigger {args.file_trigger_mib:.1f} MiB)",
    ]
    if versions:
        lines.append(f"per-version pack cost of {args.path} (newest {len(versions)}):")
        for commit, _epoch, size in versions:
            lines.append(
                f"  {commit_stamp(args.repo, commit)}  {commit[:10]}  "
                f"{size / MIB:5.1f} MiB stored"
            )
        mean = sum(size for _c, _e, size in versions) / len(versions) / MIB
        lines.append(
            f"mean per version              {mean:8.1f} MiB   "
            f"(trigger {args.per_version_trigger_mib:.1f} MiB)"
        )
    else:
        mean = 0.0
        lines.append(f"per-version pack cost        (no builds of {args.path} contain it)")

    tripped = []
    if packs == 1 and size_pack / MIB > args.pack_trigger_mib:
        tripped.append(
            f"size-pack {size_pack / MIB:.1f} MiB > {args.pack_trigger_mib:.1f} MiB"
        )
    elif packs != 1:
        lines.append(
            f"size trigger: not evaluated — this repository holds {packs} packs, so "
            "size-pack summarises its repack history; run the check in a full clone "
            "repacked by `git gc`"
        )
    if largest[1] / MIB > args.file_trigger_mib:
        tripped.append(
            f"{largest[0]} is {largest[1] / MIB:.1f} MiB > {args.file_trigger_mib:.1f} MiB"
        )
    if len(versions) >= 3 and mean > args.per_version_trigger_mib:
        tripped.append(
            f"mean {mean:.1f} MiB/version > {args.per_version_trigger_mib:.1f} MiB "
            f"over {len(versions)} builds"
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
                        help="generated path whose per-version cost the policy tracks")
    parser.add_argument("--builds", type=int, default=3,
                        help="how many recent builds of --path to report (the policy's "
                             "trigger needs three)")
    parser.add_argument("--pack-trigger-mib", type=float, default=PACK_TRIGGER_MIB)
    parser.add_argument("--per-version-trigger-mib", type=float,
                        default=PER_VERSION_TRIGGER_MIB)
    parser.add_argument("--file-trigger-mib", type=float, default=FILE_TRIGGER_MIB)
    parser.add_argument("--strict", action="store_true",
                        help="exit 1 when a trigger trips")
    parser.add_argument("--keep-pack", action="store_true",
                        help="leave the measured pack on disk for inspection")
    args = parser.parse_args(argv)
    args.repo = Path(args.repo).resolve()

    if not (args.repo / ".git").exists():
        print(f"not a git work tree: {args.repo}", file=sys.stderr)
        return 2

    try:
        measured = measure(
            args.repo, args.path, args.builds, args.commit, args.keep_pack
        )
    except (GitError, subprocess.CalledProcessError, OSError) as error:
        print(f"pack_triggers: {error}", file=sys.stderr)
        return 2

    report, tripped = build_report(args, measured)
    print(report)
    return 1 if (tripped and args.strict) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
