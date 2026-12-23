# Feed status: fresh, retained, quarantined, retired

Every published list is rebuilt from its upstream on a schedule, but not every
list updates on every build. This page is how you tell, from the outside,
**which of the four states a feed you subscribe to is in** — and what that means
for the network you run.

The distinction matters because the failure modes look alike from a browser:
a retained feed still serves full, working content; it has simply stopped
learning new names. A quarantined run publishes nothing at all, so the previous
tree stays live untouched.

## The four states

| state | what happened upstream | how you see it | what it means for your network |
| --- | --- | --- | --- |
| **fresh** | read and rewritten in this build | `# Generated:` stamp is this build's; the layer's `quality_report.json` lists no failure for it | the list is current |
| **retained** | could not be read, or produced nothing usable | the `# Generated:` stamp stops advancing while its siblings move; the layer's `quality_report.json` lists it under `unavailable_sources` | still blocking what it knew, no longer learning new names |
| **quarantined** | read, but the result failed a gate | **no new build appears at all**: no new `# Generated:` stamp anywhere, and the scheduled run goes red instead of committing; the previous tree stays live | your pinned URL is unchanged; the update did not happen |
| **retired** | the endpoint itself is gone (permanent 4xx such as `410 Gone`) | it looks retained, but the recorded reason is a 4xx and repeats on every build | frozen until the provider restores the endpoint; only the provider can fix it |

Three gates can quarantine output, and each one refuses to publish rather than
publishing less:

- `min_entries` — a per-source floor. A gate or error page served with HTTP 200
  parses into a handful of entries, which would replace a good list with junk.
- `max_delta_pct` — drift against the previously committed generation. A list
  that halves is treated as an upstream bug, not as news.
- `max_variants_per_seed` — on the hardening trees, a typo-squatting seed that
  returns more variants than the cap is skipped instead of truncated.

The first two live in `scripts/source_policies.json`; the third is set by the
hardening generator. A required feed failing one of them stops the whole build,
so "quarantined" is the one state you notice by the *absence* of a build rather
than by looking at a file.

### When the drift cap is the wrong answer

`max_delta_pct` compares a file against its own previously committed generation,
so it cannot tell a real upstream expansion from an upstream bug. When the growth
is real, the cap is raised for that one service and not for the tree: the
`mastodon` service list carries `max_delta_pct: 150` because the AdGuard service
registry grew that entry from the 97 registrable domains published on 2026-12-15
to 199 (recorded in #163), a 105% jump the 50% default refused. The exception is
raised only after the new output has been reproduced offline from the upstream the
file names, using the generator's own rule-to-domain conversion. Above the raised
cap the gate still stops the build, and `tests/test_validate_lists.py` reads this
page's number back out of the policy file so the two cannot disagree.

## The machine-readable version: `feed_inventory.json`

Everything the four-state table asks you to infer by comparing stamps is also
published as data. The daily publisher writes `feed_inventory.json` at the repo
root, one row per feed in the three profiles it generates and validates
(`services`, `security`, `rpz`), and commits it with the same build:

```bash
curl -s https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/feed_inventory.json \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); [print(r["status"], r["freshness"], r["published_at"], r["path"]) for r in d["feeds"] if not r["fresh"]]'
```

Each row carries the feed path, its profile, entry count, byte size, a SHA-256
of the exact published bytes, the `# Generated:` stamp as `published_at`, when
those bytes were last actually retrieved as `retrieved_at`, and the two status
fields. `sha256` is the same number `sha256sum` gives you on the file you
downloaded, so a subscription and the inventory can be compared directly.

The file also carries a top-level block, and every number in it is relative to
one of those fields:

| field | what it is |
| --- | --- |
| `generated_at` | the instant this file was built. Every `age_days`, `freshness` and `summary.stale` inside it is measured against this clock, not against now |
| `max_age_days` | the limit those freshness verdicts were graded against (`1.0` unless the build overrode it) |
| `profiles` | the profiles the rows cover — `services`, `security`, `rpz` |
| `schema_version` | the row layout, so a reader can tell when a field was added rather than guessing |
| `run_id` | the GitHub Actions run that built it, present when it was built in CI |
| `summary` | totals over the rows: counts per status, `stale`, `stale_paths` and `all_fresh` |
| `feeds` | the rows themselves |

**Is this file itself current?** Compare `generated_at` with the clock on your
own machine: the publisher rebuilds it every day, so an artifact more than a
day old means the build has stopped, and the `fresh` verdicts inside it describe
the instant it was written, not right now. A feed can be `fresh` in a two-day-old
inventory and stale today; the file's own `published_at` and your `date` are
enough to check that without trusting either verdict.

`source_urls` holds the upstream the publisher fetched this feed from, so a feed
that stops moving can be checked at its source instead of ours. The URL is the
`Source:` line in the feed's own header, which means the file you downloaded
names its upstream as well as the inventory. It is scrubbed of any credentials in
the URL, and a `retained` row keeps the URL of the fetch that failed, which is
the one worth looking at.

Empty is a real answer with two different meanings, and the row tells you which:

| row | empty `source_urls` means |
| --- | --- |
| aggregate layers - `services/recommended/`, `security/recommended/`, `rpz/recommended/`, `rpz/categories/`, `<layer>/categories/` | by construction. These files are assembled from many services, so they have no single upstream to name; a URL here would be a half-truth |
| a service file (`<layer>/lists/<service>/`) | curated: the domains come from this repo's `custom_domains.json`, not from a fetch, so there is no upstream to name. Every fetched service publishes its upstream or fails the build, so this is the only case left - never "this feed has no source" |

A service that is fetched from an upstream names it; a service assembled from
this repo's own curated domain data has nothing to name and stays empty. A
`retained` row carries the URL of the fetch that failed. An aggregate row never
will.

The publisher enforces that split rather than trusting it: a fetched service that
cannot name an upstream fails the build instead of publishing a file whose
provenance a subscriber could never recover. So a service file with no `Source:`
line is one of exactly two things - curated here, or a retained copy this run did
not rewrite - and never a feed that quietly lost its attribution. A curated id that
a feed also fed counts as fed: `custom_domains.json` adding domains to a service an
upstream already populated does not exempt it from naming that upstream.

| inventory `status` | meaning |
| --- | --- |
| `published` | written and validated in this build |
| `retained` | not written; the last good bytes are still being served, and `retained_since` / `retained_reason` say since when and why |
| `missing` | the previous inventory listed it and the path is not on disk |
| `unreported` | the file is on disk but this run had no quality report covering it, so nothing could be vouched for; treat it as unknown, not as fresh |

An `unreported` row appears when a report itself is missing; the run then exits
non-zero, `summary.complete` is `false`, and `summary.incomplete_reports` names
the report. The build refuses to publish rather than commit a page that quietly
drops a whole profile, and it refuses the same way if it sees no feeds at all —
so a green commit always means the inventory describes the whole tree.

`summary.all_fresh` is the one-number answer, and it is only true when there is
no stale row, no `unreported` row, no missing report and at least one feed. The
five recommended profiles are rows in here like any other, so you can check the
list you actually subscribe to rather than a category it is built from.

### What the inventory does not cover

`hardening/` and `tunneling/` publish on their own schedules, from their own
workflows, without a per-profile quality report — so they have no rows here, and
`summary.all_fresh` says nothing about them. Their rows being absent is not a
statement that they are current:

| tree | what it is | where its state is recorded | refresh |
| --- | --- | --- | --- |
| `hardening/categories/*.txt` | DNSTwist-derived lookalike blocking | [`hardening/README.md`](hardening/README.md), with per-category and per-target `published` flags in [`hardening/report.json`](hardening/report.json) — and `count` (produced this run) next to `served_count` / `retained_since`, because a target that produced nothing keeps its previous list published and a `count: 0` alone would read as an empty list. A category file is built from that run's collected names only, so `union_count` / `matches_union` / `missing_from_aggregate` record where it falls short of the per-target files beside it — subscribe to the per-target lists too if you want the whole category | on demand, when the hardening build runs |
| `hardening/active_impersonation/` | conservatively promoted live impersonation blocking | [`hardening/active_impersonation/README.md`](hardening/active_impersonation/README.md) and its review queue | several times a day |
| `tunneling/` | proxy lists, not a blocking feed | [`tunneling/README.md`](tunneling/README.md) | on demand |

If you subscribe to one of those, read its own README for state. If you want a
hardening list judged like the three generated profiles — freshness, entry count
and checksum in the same place — say so in an issue; it is a deliberate scope
boundary, not an accident of the generator.

## Tell them apart in one command

```bash
# retained / retired: who failed, and why
curl -s https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/services/quality_report.json \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); [print(u["service"], "—", u["reason"]) for u in d.get("unavailable_sources") or []]'

# retained: is this file older than its siblings?
curl -s https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/services/lists/malware/threatfox.txt | head -3
```

The rule of thumb: **compare stamps inside one tree**. Every file in a build
carries the same `# Generated:` stamp, so a file whose stamp is older than its
neighbours was carried over, not rebuilt.

## How the monitor treats a retirement

`freshness.yml` runs the retention gate daily
(`scripts/check_freshness.py --retained-max-days 30`), which fails when a feed
has been serving its last good bytes for longer than 30 days. A source that is
permanently gone would fail that gate every day forever, so the sources listed
below are also recorded in
[`scripts/known_retired_sources.json`](scripts/known_retired_sources.json) with
the provider and the issue tracking them: those report as **retired** and pass,
naming the tracking issue. Anything else retained past 30 days still fails the
job, which is the case worth waking someone for.

The register is an exemption list, so it has guards of its own, each pinned by
a test. An entry covers the exact source URL it names **and** the reason
recorded with it, so a feed that starts failing differently — a timeout, a 503 —
shares the URL but none of the exemption, and the gate names the mismatch
(`registered as retired for '410 Client Error: Gone' … which no longer describes
this failure — re-check the register`). A register that cannot be read, or an
entry missing its provider, reason or tracking issue, fails the build (exit 2)
rather than exempting anything. And an entry that matches no retained feed is
reported, so the list gets shortened instead of becoming a blanket mute.

## Current exceptions

| feed | published at | state | upstream | reason | owner |
| --- | --- | --- | --- | --- | --- |
| ThreatFox | `services/lists/malware/threatfox.txt`, `security/lists/malware/threatfox.txt`, `rpz/lists/malware/threatfox.rpz` | retired | retired `https://threatfox.abuse.ch/export/json/domains/recent/`; since the auth-key move, failures are recorded against `https://threatfox-api.abuse.ch/api/v1/` | `410 Client Error: Gone` on the retired export; with a missing or invalid `ABUSECH_AUTH_KEY`, `403 Client Error: Forbidden` on the API. Frozen at `2026-10-21 07:24:52 UTC` | abuse.ch (provider); tracked in #55, #6 and #167 |
| URLhaus | `services/lists/malware/urlhaus.txt`, `security/lists/malware/urlhaus.txt`, `rpz/lists/malware/urlhaus.rpz` | retired | retired `https://urlhaus.abuse.ch/downloads/csv_recent/`; since the auth-key move, failures are recorded against `https://urlhaus-api.abuse.ch/v2/files/exports/REDACTED/recent.csv` (the Auth-Key segment is redacted from every recorded URL) | `410 Client Error: Gone` on the retired export; with a missing or invalid `ABUSECH_AUTH_KEY`, `404 Client Error: Not Found` on the keyed export. Frozen at `2026-10-21 07:24:52 UTC` | abuse.ch (provider); tracked in #55, #6 and #167 |
| Amazon brand impersonation | `hardening/lists/brand_impersonation/amazon.txt` | quarantined by policy, previous file kept | seed `amazon.com` | `hardening/report.json` records the seed as `skipped` for returning more variants than the 300-variant `max_variants_per_seed` cap (the count moves every run, so this page does not quote it), `published: false`, "keeping the previously published list"; frozen at `2026-06-07 07:58:35 UTC` | repo policy; tracked in #61 |

An Auth-Key cannot fix the two retired endpoints: they answer `410` on the
export paths themselves, which is why the credential fix in #55 was rejected.
The sibling abuse.ch endpoint (`sslbl.abuse.ch`) still answers `200`, but that is
not evidence of health for these two — the generator skips SSLBL as an
IP-and-certificate feed rather than a domain list, so nothing published here
derives from it.

## Correcting a wrong entry

1. **Find who owns the line.** Lists under `services/lists/`, `security/lists/`
   and `rpz/lists/` are mirrors of upstream projects (Blocklist Project, Hagezi,
   OISD, StevenBlack and friends). We do not edit mirrored content: report it to
   that project, and it lands here on the next build.
2. **First-party transforms are ours** — domain normalization, the shared-host
   policy, exact-host exceptions (`exclude_exact`), active-impersonation probes
   and the hardening trees. For those, open an issue naming the full published
   URL, the exact line (`grep -n '<domain>' <file>`), and what you expected.
   Include the `# Generated:` stamp so the report is pinned to one build.
3. **A domain that must stay reachable on *your* network is an operator
   exception, not a feed change.** Allow it in your own copy — a Pi-hole
   whitelist entry, or Unbound `local-zone`/`local-data` — and leave the shared
   feed canonical. The published file keeps blocking it for everyone else,
   which is the point.

## Pin and revert a subscription

The default URL always follows the newest build:

```
https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/services/recommended/home_safe.txt
```

To freeze a subscription at one build, replace `main` with the commit SHA of
that build:

```
https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/<commit-sha>/services/recommended/home_safe.txt
```

Every publish is a single commit, so a SHA is a complete, immutable snapshot.
The build it belongs to is named by the `# Generated:` stamp inside the file;
the layer's `quality_report.json` records when that build was *validated* under
`generated_at`, a few minutes later, so the two timestamps are close but never
equal. To revert, point the subscription back at the previous SHA and reload the
resolver; keep the old copy on disk until the new one has been verified, and
verify with `sha256sum <file>` rather than by eye.

The five recommended profiles are the stable entry points — they are written on
every build:

| profile | stable path |
| --- | --- |
| Home (most home users) | `services/recommended/home_safe.txt` |
| Family (shared and kid-safe networks) | `services/recommended/family.txt` |
| Aggressive (stronger all-in-one) | `services/recommended/aggressive.txt` |
| Security (exact-host phishing) | `security/recommended/security.txt` |
| Security RPZ (Unbound and RPZ resolvers) | `rpz/recommended/security.rpz` |

Per-service and per-category files next to them
(`services/lists/<group>/<service>.txt`, `services/categories/<group>.txt`, and
the matching `security/` and `rpz/` trees) stay at the same path for as long as
the source keeps publishing. A service that disappears upstream is pruned, and
only a source the build could not read is protected from pruning — so pin a
recommended profile, or a per-service path you have confirmed, rather than a
deep path you have not. See `PUBLISHING_POLICY.md` for what the build
guarantees and `README.md` for installation.
