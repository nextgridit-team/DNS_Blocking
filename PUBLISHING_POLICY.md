# Publishing policy for generated feeds

Status: **decided** (issue #20, DNSB-015). Applies to every file the pipeline
writes under `services/`, `security/`, `rpz/`, `tunneling/` and `hardening/`.

## Decision

The generated feeds stay in `git` on `main` and keep being served straight from
`raw.githubusercontent.com`. The 816 MiB pack is **accepted as-is, not
rewritten**, and it is bounded from here on by a per-file cap plus the revisit
triggers in [Revisit triggers](#revisit-triggers).

Three things are therefore true about this repository, on purpose:

- History is append-only. No filter-branch, no force-push, no rewritten hashes,
  so every fork, clone and pinned raw URL keeps working.
- The large category and profile feeds are part of the published product, not
  build leftovers. Deleting them or moving them behind a release asset would
  break the install instructions in `README.md`, `llms.txt` and every
  subscriber's blocklist URL.
- Growth of the pack is expected and is not itself a bug. A *single file*
  jumping into the tens or hundreds of MiB is a bug and fails CI.

## Measured state at the decision (2026-12-06)

    $ git count-objects -vH
    count: 205
    size: 1.48 MiB
    in-pack: 224813
    packs: 1
    size-pack: 816.44 MiB

    $ git ls-tree -r -l HEAD | awk -F'\t' '{split($1,a," "); s+=a[4]; n++} END {printf "%d files %.1f MiB\n", n, s/1048576}'
    8466 files 285.7 MiB

Split of the working tree:

| Content | Files | Size |
|---------|-------|------|
| Generated feeds (`services/ security/ rpz/ tunneling/ hardening/`) | 8410 | 285.3 MiB |
| Authored source, docs, workflows, tests | 56 | 0.47 MiB (58 files / 0.48 MiB once this policy and its test are in) |

So the pack is 2.9x the size of the tree it renders, over 942 commits of which
674 are scheduled `Update blocklists - ...` commits (daily, since 2025-11-03).

### Where the pack actually goes

`git verify-pack` sizes attributed back to paths, top ten. The numbers are the
sizes `verify-pack` reports for each blob — i.e. the blob's delta against whatever
base the repacker chose, not what the path costs when packed on its own — so the
table says *where the bytes in the current pack sit*, and nothing about per-build
cost:

| Path | Pack bytes reported | Blob versions |
|------|---------------------|---------------|
| `services/recommended/family.txt` | 206.6 MiB | 77 |
| `services/categories/phishing.txt` | 116.6 MiB | 201 |
| `security/categories/phishing.txt` | 106.2 MiB | 86 |
| `services/lists/phishing/phishing_army.txt` | 59.8 MiB | 172 |
| `services/recommended/aggressive.txt` | 21.0 MiB | 77 |
| `services/lists/abuse/blp_abuse.txt` | 19.0 MiB | 79 |
| `services/recommended/home_safe.txt` | 18.5 MiB | 77 |
| `services/lists/phishing_army.txt` | 18.5 MiB | 30 |
| `rpz/recommended/security.rpz` | 18.0 MiB | 77 |
| `security/recommended/security.txt` | 18.0 MiB | 77 |

Delta compression is doing its job: a daily commit changes well under 1% of any
file (between the last two scheduled runs `home_safe.txt` moved 1265/1088 lines
out of 933611, 0.25%). `family.txt` is the outlier — 25% of the whole pack in 77
blobs — because it is a filtered blend whose ordering is not stable enough for the
packer to keep a short delta chain.

A delta size is **not** a per-build cost, and this table cannot be turned into
one: the same 26.5 MiB version of `family.txt` reads 9.13 MiB on one day and
0.00 MiB on the next, because the figure follows the repacker's choice of base,
not the feed. It also moves with the clone: reusing stored deltas, one commit
packs to 931.7 MB in a long-lived local clone and 991.4 MB in a fresh one. A
per-version cost therefore has to be read from a pack the measurement built
itself — `scripts/pack_triggers.py` builds one with `--no-reuse-delta` and reads
each version's stored size out of it. See
[Revisit triggers](#revisit-triggers).

### The oversized history is early history

The largest blobs ever committed are all `services/categories/phishing.txt`
from the first months of the pipeline, before Public Suffix List-aware
normalisation tightened the feeds:

    97.7 MiB  2026-01-11 (f7b3195bd)
    83.7 MiB  2025-11-12 (cf85903cb)
    69.8 MiB  2025-11-11 (041d08be4)
    55.8 MiB  and 41.8 MiB (2026-01 and 2025-11)

The same file is 9.6 MiB today, roughly ten times smaller than its worst
version. The pipeline defect that produced those blobs is already fixed; only
their bytes remain in history.

These are the figures **at the decision**, kept as a historical record. They are
not re-derived: `tests/test_repo_size_policy.py` enforces the two caps and the
name of the largest file, and never compares this block against the tree. For the
current numbers, run the commands under [How to re-measure](#how-to-re-measure).

## Options considered

| Option | Effect | Why not now |
|--------|--------|-------------|
| **A. Keep publishing from `main`, accept the pack** (chosen) | Nothing breaks; history stays append-only | Pack keeps growing, so it needs a guard and a trigger |
| B. Publish feeds as GitHub release assets | Tree stays tiny | Breaks every documented raw URL and every subscriber's blocklist; Pi-hole/AdGuard need a fetch step; adds a moving `latest` indirection to a product whose selling point is a stable URL |
| C. Publish feeds from a separate `data` branch | `main` stays small, raw URLs survive as `/data/...` | Every consumer URL changes anyway, and the pack is still downloaded by anyone cloning the default branch, so the saving is cosmetic |
| D. Rewrite history (`filter-repo` / BFG) | Pack would drop to roughly the tree size | Force-push to `main`; every fork, clone and commit hash in every issue becomes invalid; the issue itself requires coordinating this with everyone who cloned. Not something a fix branch can do, and not worth it while the growth is bounded |

Option D remains the documented escape hatch if a revisit trigger trips — see
[Migration path](#migration-path).

## The policy

1. Generated feeds are committed to `main` and served from
   `raw.githubusercontent.com/<owner>/DNS_Blocking/main/<path>`. Those URLs are
   a public interface: do not rename or move a published path without a
   redirect plan.
2. No single tracked file may exceed **40 MiB**. The largest generated file
   is `services/recommended/aggressive.txt`, and the regressions this cap catches
   were the oversize `services/categories/phishing.txt` blobs recorded under
   [measured state](#measured-state-at-the-decision-2026-12-06).
   `tests/test_repo_size_policy.py` enforces the cap on every pull request, and it
   takes the file name from the tree and the cap from its own constant, so neither
   can disagree with this sentence without a test failing.
3. Hand-maintained content — every tracked file outside the five generated roots,
   *excluding* the build outputs committed at the repo root — stays under **2 MiB**
   total. Those root build outputs (`feed_inventory.json` today) are held to their
   own per-file ceiling instead, because they are written by the build and grow with
   the number of published feeds. The budget exists so a stray dump (`results.tsv`, a
   report JSON) cannot quietly become tracked source.
4. Anything that would need a bigger file than the cap goes to a release asset
   or a new issue first — never into a pull request that raises the cap.
5. Do not add generated feeds to `.gitignore` or `.gitattributes` as a size
   measure. Ignoring them unpublishes them; marking them binary defeats the
   delta compression that makes this repo viable at all.

## Acceptance note

This is the explicit acceptance the issue's verify gate asks for:

> The 816.44 MiB pack (`git count-objects -vH`, 2026-12-06) is accepted. The
> growth it represents is 674 daily publications of a 285.3 MiB generated tree,
> of which the historical oversize (97.7 MiB single blobs) is already-fixed
> early history. No history rewrite is performed. The cost is bounded by the
> 40 MiB per-file cap enforced in CI and by the revisit triggers below.

## Revisit triggers

Open a follow-up issue (and start the migration below) when any of these holds:

- `git count-objects -vH` reports `size-pack` above **1.5 GiB** after
  `git gc` on a full clone — roughly double today, i.e. several more months of
  daily commits. "After `git gc` on a full clone" is part of the measurement, not
  decoration: `size-pack` summarises however many packs the clone holds, and one
  commit reads 957.9 MiB in a fresh clone, 891.5 MiB in that clone after
  `git gc`, and 1883.2 MiB in a working tree carrying fifteen packs.
  `scripts/pack_triggers.py` prints that figure, reports how many packs it covers,
  and **refuses to compare a multi-pack number against this trigger** rather than
  reporting a verdict it cannot support.
- GitHub starts warning about clone size, or reports the repository above
  5 GiB.
- Any generated file trips the 40 MiB cap, or `family.txt` keeps costing more
  than 5 MiB of pack per daily version for three consecutive runs — where the
  figure is each version's **stored size in a pack built for the measurement**
  (`--no-reuse-delta`, one thread), which is what `scripts/pack_triggers.py`
  prints. Delta sizes from `git verify-pack` on whatever pack the clone happens to
  hold cannot answer this: they measure the packer's choice of base, not the build
  (see [Where the pack actually goes](#where-the-pack-actually-goes)).

Both size figures above are computed, not eyeballed: `scripts/pack_triggers.py`
builds that fresh pack once, prints the three thresholds beside the measured
values, and exits non-zero under `--strict` when one trips. Building it takes
about six minutes on this history; that is the price of a number that survives
being re-run on another machine — two independent clones of the same commit
measured 243.0 MiB and 242.6 MiB, while reuse-on packing of that commit differed
by 6%. `tests/test_pack_triggers.py` reads the three
numbers back out of this section, so the tool cannot compare a threshold this page
stopped stating.

## How to re-measure

    # the revisit triggers, in one command: fresh pack size, largest file, the
    # per-version stored cost of the tracked file, and the verdict
    python3 scripts/pack_triggers.py --commit origin/main --builds 3

    # pack and object counts as the clone sees them
    git count-objects -vH

    # tracked tree: files and bytes, split into generated vs authored
    git ls-tree -r -l HEAD | awk -F'\t' '{split($1,a," "); print a[4], $2}' |
      awk -v OFS='\t' '{ if ($2 ~ /^(services|security|rpz|tunneling|hardening)\//) {g+=$1; gn++} else {c+=$1; cn++} }
        END { printf "generated: %d files %.1f MiB\nauthored:  %d files %.2f MiB\n", gn, g/1048576, cn, c/1048576 }'

    # where the bytes in the current pack sit (delta sizes; not per-build cost)
    git verify-pack -v .git/objects/pack/*.idx | awk '$2=="blob"{print $1, $4}' > /tmp/packblobs.txt
    git rev-list --objects --all > /tmp/sha2path.txt
    python3 - <<'PY'
    import collections
    size = {}
    for line in open('/tmp/packblobs.txt'):
        sha, sz = line.split()
        size[sha] = int(sz)
    by_path, versions = collections.Counter(), collections.Counter()
    for line in open('/tmp/sha2path.txt'):
        parts = line.split(maxsplit=1)
        if len(parts) < 2:
            continue
        sha, path = parts[0], parts[1].strip()
        if sha in size:
            by_path[path] += size[sha]
            versions[path] += 1
    for path, packed in by_path.most_common(10):
        print(f"{packed/1048576:7.1f} MiB  {versions[path]:4d} versions  {path}")
    PY

`scripts/pack_triggers.py` reads the repository only: it writes its pack into a
temporary directory, so no checkout moves, no ref is created and nothing in the
repository is pruned. It needs the full history (a shallow clone cannot pack it),
and it takes about six minutes on this repository. Its figures describe the
commit; the `count-objects` and `verify-pack` numbers describe the clone, so
compare those only against another full clone.

## Migration path

If a trigger trips, migrate in this order so no consumer URL breaks on the day
it happens:

1. Create a `data` branch that holds only the generated roots, published from
   the existing workflows with the same paths.
2. Add `services/`, `security/`, `rpz/`, `tunneling/` and `hardening/` to
   `.gitignore` on `main` and keep small stub files at the old paths that state
   where the feed moved.
3. Update `README.md`, `llms.txt`, `repo-index.json` and each layer README to
   the `/data/...` raw URLs, and keep the old URLs resolving for one release.
4. Only then consider trimming `main`'s history, coordinated with forked
   maintainers, in a window announced in the repository.

## See also

- `.github/workflows/update.yml` — the scheduled publisher that commits the feeds.
- `scripts/pack_triggers.py` — measures the revisit triggers above (fresh pack
  size, largest tracked file, per-version pack cost of `family.txt`) and prints the
  verdict.
- `tests/test_repo_size_policy.py` — the caps above, enforced on every PR.
- `tests/test_pack_triggers.py` — the trigger figures above, read back out of this
  page and compared with the tool's constants on every PR.
