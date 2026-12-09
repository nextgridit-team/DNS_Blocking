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
| **quarantined** | read, but the result failed a gate | the run fails and nothing publishes; the working tree is discarded, the last good commit stays live | your pinned URL is unchanged; the update silently did not happen |
| **retired** | the endpoint itself is gone (permanent 4xx such as `410 Gone`) | it looks retained, but the recorded reason is a 4xx and repeats on every build | frozen until the provider restores the endpoint; only the provider can fix it |

Two gates decide *quarantined*: a per-source `min_entries` floor (a gate or
error page served with HTTP 200 parses into a handful of entries) and
`max_delta_pct` drift against the previously committed generation (a list that
halves is treated as an upstream bug, not as news). Both live in
`scripts/source_policies.json`; a required feed failing either one stops the
whole build rather than publishing a shrinking list.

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

## Current exceptions

| feed | published at | state | upstream | reason | owner |
| --- | --- | --- | --- | --- | --- |
| ThreatFox | `services/lists/malware/threatfox.txt`, `security/lists/malware/threatfox.txt`, `rpz/lists/malware/threatfox.rpz` | retired | `https://threatfox.abuse.ch/export/json/domains/recent/` | `410 Client Error: Gone`; frozen at `2026-10-21 07:24:52 UTC` | abuse.ch (provider); tracked in #55 and #6 |
| URLhaus | `services/lists/malware/urlhaus.txt`, `security/lists/malware/urlhaus.txt`, `rpz/lists/malware/urlhaus.rpz` | retired | `https://urlhaus.abuse.ch/downloads/csv_recent/` | `410 Client Error: Gone`; frozen at `2026-10-21 07:24:52 UTC` | abuse.ch (provider); tracked in #55 and #6 |
| Amazon brand impersonation | `hardening/lists/brand_impersonation/amazon.txt` | quarantined by policy, previous file kept | seed `amazon.com` | the live variant count exceeds `max_variants_per_seed`, so the seed is skipped each build; frozen at `2026-06-07 07:58:35 UTC` | repo policy; tracked in #61 |

An Auth-Key cannot fix the two retired endpoints — they answer `410` to an
unauthenticated request and to any credential alike. The sibling abuse.ch feed
(`sslbl.abuse.ch`) still answers `200` and still updates, which is why only
these two paths are frozen.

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
The build it belongs to is named by the `# Generated:` stamp inside the file,
and again under `generated_at` in the layer's `quality_report.json`. To revert, point the subscription back at the previous
SHA and reload the resolver; keep the old copy on disk until the new one has
been verified, and verify with `sha256sum <file>` rather than by eye.

The five recommended profiles are the stable entry points:

| profile | stable path |
| --- | --- |
| Home (most home users) | `services/recommended/home_safe.txt` |
| Family (shared and kid-safe networks) | `services/recommended/family.txt` |
| Aggressive (stronger all-in-one) | `services/recommended/aggressive.txt` |
| Security (exact-host phishing) | `security/recommended/security.txt` |
| Security RPZ (Unbound and RPZ resolvers) | `rpz/recommended/security.rpz` |

Per-service and per-category files next to them (`services/lists/<group>/<service>.txt`,
`services/categories/<group>.txt`, and the matching `security/` and `rpz/` trees)
are as stable as the recommended profiles: a build adds paths, it does not move
them. See `PUBLISHING_POLICY.md` for what the build guarantees and `README.md`
for installation.
