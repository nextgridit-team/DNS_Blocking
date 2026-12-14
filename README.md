# 🛡️ DNS Filters & Blocking Lists
![Auto Update](https://img.shields.io/badge/Update-Automated-success)
[![Update](https://github.com/nextgridit-team/DNS_Blocking/actions/workflows/update.yml/badge.svg)](https://github.com/nextgridit-team/DNS_Blocking/actions/workflows/update.yml)
![License](https://img.shields.io/github/license/nextgridit-team/DNS_Blocking)
![Lists](https://img.shields.io/badge/Lists-1200%2B-blue)
![Last Updated](https://img.shields.io/github/last-commit/nextgridit-team/DNS_Blocking)

Public DNS blocklists for people who want a practical one-stop shop instead of hunting down a dozen separate feeds.

Choose a feed for your resolver and watch a first subscription on the
[DNS Blocking product page](https://www.nextgridit.com/products/dns-blocking/) —
the canonical page for evaluating the profiles before you subscribe. If a
subscription blocks something it should not, or you want to report a broken
feed, that starts in [Issues](https://github.com/nextgridit-team/DNS_Blocking/issues).

This guide is written for the **feed operator**: the person who runs the
resolver, paste one URL and keeps it running. It covers subscription, the result
you should expect first, how updates arrive, and how to roll back. Editing the
lists themselves is a separate job (see [Request a Domain Addition](#request-a-domain-addition)).

This repository is built for:
- Pi-hole blocklists
- AdGuard Home DNS blocklists
- Unbound RPZ feeds
- NextDNS custom lists
- phishing, malware, scam, tracking, parental-control, and optional hardening DNS blocking

This repo now ships:
- standard Pi-hole / AdGuard-friendly hosts lists
- exact-host security feeds
- Unbound-ready RPZ zone files
- optional brand-impersonation and live-impersonation hardening layers

## Watch The Walkthrough

A 21-second animated walkthrough — numbered instruction cards, not a live
terminal capture — over these published feeds: read the build date, add the URL
once, check a hostname in the published file, roll back to a pinned build. It
shows the download and the file contents, not a resolver answering — for that,
use the per-client checks below.

[![Terminal walkthrough: subscribe, verify, roll back](docs/media/walkthrough-poster.png)](docs/media/walkthrough.mp4)

- Video: [`docs/media/walkthrough.mp4`](docs/media/walkthrough.mp4) — H.264,
  1024×600, 21 s, 56 KB. Silent by design: every instruction is on-screen text,
  light grey on a near-black background (about 15:1 contrast).
- The `# Format:` line in the recording is a snapshot of the build it was taken
  against. Match the shape — `# Format: Hosts file` on one line, then
  `# Original domains (before deduplication): N` — not the exact sentence: that
  line has been reworded before and can be reworded again without the file
  changing format. [Expected First Result](#expected-first-result) shows what the
  current line says and how to test it. The on-screen menu paths are a snapshot
  too: the clip says `Settings` → `Blocklists`, which Pi-hole renamed to
  `Settings` → `Lists` in v6. The written steps below use the current labels.
- The clip's step 2 heading ends "then update gravity", which is Pi-hole's own
  step; the same card lists AdGuard Home, and [Start Here](#start-here) sends
  Unbound to an RPZ zone. Neither has a gravity step — Quick Start step 3 below
  gives each client its own: Pi-hole `Tools` → `Update Gravity` (or `pihole -g`),
  AdGuard Home's list refresh, Unbound's reload. The recording names the Pi-hole
  one because it was made against Pi-hole; take the update step from the written
  instructions for your client.
- Diagram: [`docs/media/subscription-flow.svg`](docs/media/subscription-flow.svg)
  — scalable, with a `<title>`/`<desc>` summary for screen readers and a written
  text alternative in [Subscription Flow](#subscription-flow).

## Quick Start

One feed, one client, about a minute. The file format has to match the client —
this is the step that most first attempts get wrong:

| Client | Subscribe to | Not this |
|--------|--------------|----------|
| Pi-hole | a hosts list under `services/` or `security/` | the RPZ file |
| AdGuard Home | a hosts list under `services/` or `security/` | the RPZ file |
| Unbound | `rpz/recommended/security.rpz` | a hosts list — it is not a zone |

1. Pick one recommended URL from [Start Here](#start-here) in the format your
   client accepts. Every feed lives under the same stable base,
   `https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main`,
   so only the path changes between profiles.
2. Add it in the client: Pi-hole v6 → `Settings` → `Lists` → paste the address →
   `Add` (v5 still says `Group Management` → `Adlists`); AdGuard Home →
   `Filters` → `DNS blocklists`; Unbound → an `rpz:` clause pointing at the
   downloaded `.rpz` file.
3. Run the client's own update step. Adding a URL does not ingest it: Pi-hole
   needs Tools → Update Gravity (`pihole -g`), AdGuard Home needs the list to
   refresh, Unbound needs a reload. Then prove it with the per-client checks
   under [Expected First Result](#expected-first-result).

Nothing in this guide writes to a resolver for you, and no step needs write
access to this repository.

## Expected First Result

**Downloading the file proves the URL, not that your resolver loaded it.** A
`curl | head | grep` against the published file tells you the feed is reachable
and what it contains; it says nothing about what your resolver answers. Prove
ingestion against the resolver itself.

### What the feed contains

A recent build's header reads (the `Generated:` line on your own copy will be
newer — it is the build you downloaded, not this one; the category list is
elided because it is the build's own answer, and the next paragraph says how to
read yours):

```
# Home Safe
# Generated: 2026-12-13 01:50:10 UTC
# Format: Hosts file (0.0.0.0 domain.com) - blocks the domain, not its subdomains
# Included categories: abuse, …, tracking
# Original domains (before deduplication): ...
```

`Included categories:` is that build's own list of merged groups, and it is the
one header line worth checking before you subscribe, because it decides what you
actually get: `Home Safe` covers abuse, badware hosting, dynamic DNS, malware,
phishing, redirect and scam names plus tracking — it does **not** include adult,
dating, gambling, drugs or vaping content. Those categories exist and are
published on their own (`services/categories/adult.txt` and its siblings), and
the `Family` bundle merges them together with the Home Safe groups. Read the
line in the file you downloaded rather than this page: the bundles are re-tuned
as sources change, so a category list copied into a document goes stale.

That is a recommended bundle. A single service list carries two more lines, and
they tell you where the names came from and which group the file belongs to:

```
# Netflix
# Category: streaming
# Generated: 2026-12-13 01:50:10 UTC
# Format: Hosts file (0.0.0.0 domain.com) - blocks the domain, not its subdomains
# Source: https://upstream.example.invalid/services.json
# Original domains (before deduplication): ...
```

The optional [hardening lists](hardening/README.md) are opt-in, and say so in their
own header. The per-brand lists name the seeds they were generated from, so you can
judge a lookalike yourself:

```
# Acme Brand Impersonation Hardening
# Category: brand_impersonation
# Generated: 2026-12-13 01:50:10 UTC
# Format: Hosts file (0.0.0.0 hostname) - exact hostnames preserved
# Seed domains: acme.example, acme-corp.example
# Purpose: Optional DNSTwist-based typo-squatting and impersonation hardening
```

The aggregate `hardening/categories/brand_impersonation.txt` is built from every
seed at once, so it carries `Purpose:` but no seed list, and the active-impersonation
lists carry `Entries:` instead — the count of hosts the review stage admitted.

Every header line, and what it is for:

| line | what it tells you |
| --- | --- |
| `Generated:` | when our publisher last wrote this file. It is our clock, not the upstream's: a feed that keeps answering with old data is re-stamped every build |
| `Format:` | what the body is, and therefore what a record line means |
| `Included categories:` | bundles only: which category lists were merged into this file, so you can subscribe to the narrower one instead |
| `Category:` | per-source and hardening lists (`services/lists/**`, `security/lists/**`, `rpz/lists/**`, `hardening/lists/**`): the group the file belongs to, matching the directory it sits in |
| `Source:` | per-source lists only (`services/lists/**`, `security/lists/**`, `rpz/lists/**`): the upstream this build actually fetched the names from, one line per upstream. It is stripped of any credentials, so it is safe to open and share. A bundle has none because it is assembled here. A retained file is frozen from the last build that reached its upstream, so it carries a `Source:` line only if it froze after that line existed; where it does not, the upstream and the reason it stopped answering are recorded in `feed_inventory.json` and `FEED_STATUS.md`, not in the file you downloaded |
| `Original domains (before deduplication):` | how many names the build started with, before duplicates across sources were merged |
| `Dropped:` | RPZ files only, present when a name was too long to encode inside the zone origin — the served count sits short of the stated input by exactly this many |
| `Purpose:` | hardening lists only: what the list is for. These are opt-in and high-sensitivity — a lookalike domain is blocked whether or not anyone is squatting on it today |
| `Seed domains:` | hardening lists only: the real brands whose typo-squat variants were generated, so you can judge the variants yourself |
| `Entries:` | hardening active-impersonation lists only: how many hosts the file holds, when the file was written by the review stage rather than the aggregate build |

The `Format:` line names the format, and it means what it says. A hosts entry
blocks the name it names: with `0.0.0.0 example.com` in the file, your resolver
answers `0.0.0.0` for `example.com` and still resolves `www.example.com` through
its upstream. The sources list the subdomains they know, so coverage of a domain
family is broad — but it is a list of names, never a wildcard, and the RPZ files
are no different: each header reads `; Format: RPZ (exact hostnames preserved)`
and the body is one `<name> CNAME .` line per hostname, with no `*` records at
all. Whole-domain coverage is therefore something you add yourself, in your own
resolver's local rules, on top of the subscription — see
[If A Block Breaks Something](#if-a-block-breaks-something) for the per-client
screen that holds those rules.

Read the sizes off the copy you downloaded, not off this page: they move a
little every build, and a number printed here is wrong by the next publish.
`Home Safe` is the largest of the three, `Security` carries the same hostnames
in exact-hostname form, and `Security RPZ` carries them again as RPZ records.
Each file states its own input in its header —
`Original domains (before deduplication): <n>` — and never serves more than
that: the hosts variants serve one line per distinct name, so their served count
is below the stated input by however many names two sources share (that is what
"before deduplication" means), and the RPZ file serves the same names as records
but can sit just short, because an owner name too long to encode inside the zone
origin is dropped, with the header saying so on a
`; Dropped: <k> name(s) too long ...` line. On your copy the records should sit
at or under the stated input, never above it, and never thousands short without
the `Dropped:` line explaining it. To read those numbers:

```bash
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/services/recommended/home_safe.txt -o home_safe.txt
head -3 home_safe.txt                  # build date and format
grep -c '^0\.0\.0\.0 ' home_safe.txt    # entries in the file
grep -m1 '^0\.0\.0\.0 ' home_safe.txt   # one real hostname to test with
```

### Pi-hole — prove the list was loaded

After Update Gravity, the gravity log reports `Received <n> domains from 1
adlist` with `n` in the hundreds of thousands, and `Settings` → `Lists` shows a
fresh "List was last updated" (Pi-hole v5 calls the same screen `Group
Management` → `Adlists`). Both are Pi-hole reading the downloaded list; neither
is the resolver answering yet. Then query Pi-hole directly:

```bash
dig @<pi-hole-ip> <hostname from the list> +short   # -> 0.0.0.0
pihole -q <hostname from the list>                  # names the adlist that matched
```

A name that is not in the list should still resolve normally through the same
server. If the count is non-zero but the query answers with a real address, the
device is not using Pi-hole for DNS, or the answer was cached — flush with
`pihole restartdns` and re-query.

### AdGuard Home — prove the list was parsed

`Filters` → `DNS blocklists` shows a `Rules` count per list. A freshly added
list with `0` rules has been downloaded but not parsed, and blocks nothing —
refresh it before drawing conclusions. With a non-zero count:

```bash
dig @<adguard-home-ip> <hostname from the list> +short   # -> 0.0.0.0
```

AdGuard Home's default blocking mode answers `0.0.0.0`; if you changed the mode
to NXDOMAIN or a custom IP, expect that answer instead. An unlisted name still
resolves.

### Unbound — subscribe the RPZ file, not a hosts list

Two settings decide whether RPZ works, and the second is the one people miss.

**1. The zone has to be a zone.** The hosts lists are not zones. Pointing an
`rpz:` `zonefile:` at a hosts list makes Unbound refuse to start (measured on
1.22.0):

```
error: parse error ... 2:7: Syntax error, could not parse the RR's type
error: error parsing zonefile ... for <your rpz name>.
fatal error: auth_zones could not be setup
```

Subscribe `rpz/recommended/security.rpz` (or a category file under `rpz/`)
instead.

**2. The `respip` module has to be loaded.** A default `module-config` does not
include it, and Unbound then exits with:

```
fatal error: RPZ requires the respip module
```

A config that loads one downloaded zone looks like this — `respip` goes first,
before `validator` and `iterator`:

```
server:
    module-config: "respip validator iterator"
rpz:
    name: dnsb-security.rpz
    zonefile: "/var/lib/unbound/dnsb-security.rpz"
```

If you already set `module-config` for DNSSEC, keep your modules and add
`respip` at the front. Download `security.rpz` into the `zonefile:` path on your
own schedule, then `unbound-control reload` (or restart the service) — the
`rpz:` file is read at load time.

Then verify from the resolver:

```bash
dig @<unbound-ip> <hostname from the zone> +noall +comments | grep status:  # -> NXDOMAIN
dig @<unbound-ip> example.com +noall +comments | grep status:             # -> NOERROR
```

An RPZ-matched name answers `NXDOMAIN` (policy), not `0.0.0.0`; a resolver
returning `0.0.0.0` for an RPZ zone is answering from the wrong mechanism. If the
first `dig` returns `NOERROR` with a real address, the zone never loaded — check
the `rpz:` path and that `respip` is in `module-config`.

### How these checks were verified

Locally, on synthetic `example.*` names, with no live resolver touched: a hosts
file loaded into dnsmasq — the engine Pi-hole and AdGuard Home both wrap —
answers `0.0.0.0` for its entries and resolves unlisted names; the same names
written as RPZ `CNAME .` records in Unbound 1.22 answer `status: NXDOMAIN` while
an unlisted name answers `status: NOERROR`; and the hosts file used as an RPZ
`zonefile` fails the parse above and serves nothing.

## Updates

You do not have to do anything after the first subscription.

- **The publisher rebuilds daily.** Each build commits new bytes to `main`
  (typically around 01:50 UTC) and leaves every published URL unchanged.
- **Your client refreshes on its own schedule.** Pi-hole re-runs gravity, AdGuard
  Home has an auto-update interval per list, Unbound reloads the RPZ it
  includes. Set that interval to daily or slower; there is nothing to gain from
  fetching a file that changes once a day.
- **To confirm a new build arrived**, compare the feed's `Generated:` line with a
  build, not with a commit date. The `Last Updated` badge at the top counts every
  commit on `main`, and a documentation merge moves it without republishing a
  single feed — so read the badge as "something landed", never as "a build
  happened". The committed answer is `published_at` in
  [`feed_inventory.json`](feed_inventory.json), which only a build writes, and the
  newest run on the [publish workflow](https://github.com/nextgridit-team/DNS_Blocking/actions/workflows/update.yml)
  says when that build started. Neither of those is the same question as "did my
  client load it": for that, ask the client how many entries it holds now versus
  the last time you looked.
- **If a build ever misbehaves**, roll back with the pinned-URL method below —
  the previous build stays downloadable forever.

### When One Feed Stops Updating

Builds can outlive their sources. If one upstream source goes away, the publisher
keeps the last good bytes for that file rather than publishing an empty list or
deleting the URL — your subscription keeps serving a known-good copy, and the file
simply stops changing. That is deliberate: a stale list blocks what it blocked
yesterday, which is safer than a file that suddenly matches nothing.

Two consequences worth knowing:

- **The repo badge moving does not mean your file moved.** The badge is the newest
  commit on `main`, whichever kind it is — a build, or a documentation merge that
  publishes nothing. A per-source file has its own `Generated:` line; compare
  *your* file's line with the newest build's stamp to see whether that feed is
  still advancing.
- **A frozen feed is visible, not silent.** Compare *your* file's `Generated:`
  line with a sibling's across two builds: a feed that stops advancing keeps the
  old date while the others move. In the published tree the dead *source* is
  listed in its layer's `quality_report.json` (`services/`, `security/`, `rpz/`)
  under `unavailable_sources` — one entry per upstream with `service`, `url` and
  `reason` (`"410 Client Error: Gone for url: …"`), **not** per file: one dead
  source can leave several files frozen. To see *which* files that is, read
  [`feed_inventory.json`](feed_inventory.json) and look at
  `summary` → `stale_paths`: it lists every frozen file by path, so you do not
  have to grade rows yourself. (If you want the evidence per file, the rows for
  that `service` are the ones with `status: retained` and a stale `age_days`.)
  That is what a retained feed looks like today. Every row carries `path`,
  `entries`, `bytes`, `sha256`, `published_at`, `age_days`, `freshness`
  (`fresh`/`stale`) and `status` (`published`/`retained`), and the top-level
  `summary` block holds the counts — `published`, `retained`, `missing`,
  `stale` and the rest of that block's fields. Read the totals from `summary`
  rather than from a number here — it moves when a source is added or retired,
  and a retained row's `age_days` grows every day. [`FEED_STATUS.md`](FEED_STATUS.md)
  puts the four states, the current source exceptions and the pin/revert steps on
  one page; it is the place to start if you only read one of these.
  Per-file age is graded as well as per-tree age: the daily freshness monitor runs
  `python3 scripts/check_freshness.py --max-age-days 3 --retained-max-days 30
  --known-retired scripts/known_retired_sources.json`, so it fails when a tree's
  newest `Generated:` stamp is older than three days and also when a `retained`
  row has been carried longer than thirty — except for a source recorded in the
  known-retired register, which reports as retired and names its tracking issue.
  The six frozen abuse.ch files are exactly that case: the inventory says which
  files and why, `FEED_STATUS.md` says who owns the fix, and the register keeps
  the monitor red only for a retention someone can act on.

Four things can happen to a feed on a given build, and they look different from the
subscriber's side:

| What happened | How you see it |
|---------------|----------------|
| **Fresh** | the file's `Generated:` line advanced with this build, and its layer's `quality_report.json` lists no failure for it |
| **Retained** | the upstream could not be read or returned nothing usable; your file keeps its last good bytes and its old `Generated:` line, the layer's `quality_report.json` lists the dead source under `unavailable_sources` with the reason, and the inventory marks the affected files `retained` |
| **Quarantined** | the upstream *was* read but the result failed a gate; **no new build appears at all** — no file's stamp moves and the scheduled run goes red instead of committing, so your pinned URL still serves the previous build |
| **Retired** | the endpoint itself is gone (a permanent `410 Gone`, for example). It looks retained from your side, and only the provider can restore it |

Retained and quarantined are the two that matter to you: a retained feed is still
serving correct, working content, while a quarantined one means the whole build was
refused — neither one breaks your pinned URL.

If your file's `Generated:` line stops advancing while others keep moving, check the
layer's `quality_report.json` under `unavailable_sources` — the entry names the
service and the URL, and `feed_inventory.json` shows which files that service
feeds and how old they are — before debugging your client: your subscription is
probably fine and the upstream is not. Switching to a
different source is a repo-side change, not something you have to do in your
resolver.

## Stable URLs And Rollback

Two shapes, one tree:

| Mode | URL shape | Serves |
|------|-----------|--------|
| Latest | the base above plus `<layer>/<path>` | whatever the last daily build published |
| Frozen | the same path with `main` replaced by a commit SHA | exactly one build, unchanged forever |

- **Nothing moves.** Published URLs stay valid; a new daily build changes the
  bytes behind the `main` URL, never its address. Subscribers keep working
  without any action.
- **Roll back by pinning.** Swap the client's URL for the previous commit's
  version of the same path (for example
  [url_shortener.txt at 715050669](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/715050669/services/categories/url_shortener.txt))
  and update the client. That copy keeps serving after any later rebuild.
- **Unsubscribe.** Remove the URL from the client and run its update step once
  (gravity, in Pi-hole). Nothing else on the client changes.

## Subscription Flow

Text alternative for the diagram above:

1. **Publisher** — GitHub Actions builds and validates `services/`, `security/`
   and `rpz/` daily on the `main` branch, and the same run refreshes
   `tunneling/`. `hardening/` follows its own schedule — four days a week, plus
   a daily active-impersonation pass — so a hardening list can be a day or two
   older than the rest without anything being broken. The feed is committed,
   not served live.
2. **Stable URLs** — the `main` URL always points at the newest build; a
   commit-pinned URL points at one frozen build. Neither address ever changes.
3. **Resolver** — Pi-hole, AdGuard Home or Unbound subscribes to one of those
   URLs and refreshes it on its own schedule.
4. **Verify** — two different things: the feed header carries its generation
   date and any hostname can be checked in the downloaded file with a single
   `grep`, while proof that the resolver ingests it comes from the client's own
   state and a query against the resolver ([Expected First
   Result](#expected-first-result)).
5. **Roll back** — switch to a pinned URL, or remove the URL and refresh once.
   Clients keep seeing the resolver's current answer throughout.


## Machine-Readable Docs

If you are indexing or summarizing this repository with an LLM, start here:

- [llms.txt](llms.txt)
- [llms-full.txt](llms-full.txt)
- [repo-index.json](repo-index.json)

## If A Block Breaks Something

Two different problems, two different fixes: you need the name working now, and the
list itself is wrong.

**Unblock one name locally.** Your subscription stays exactly as it is — only your own
resolver changes, and the exception survives the next update:

- **Pi-hole** — `pihole allow example.com`. Pi-hole's published priority order puts
  *exact allow entries* above subscribed blocklists (exact allow, regex allow, exact
  deny, subscribed allow, subscribed deny, regex deny), so one exact allow wins over
  these lists without editing them. Allow the exact name you need: these hosts files
  block listed names only, so `www.example.com` has to be allowed in its own right.
- **AdGuard Home** — add `@@||example.com^` to **Filters → Custom filtering rules**.
  An `@@` rule turns filtering off for that name and its subdomains.
- **Unbound** — keep a small RPZ zone of your own holding `www.example.com IN CNAME
  rpz-passthru.` lines and load it beside the subscription, as a second `rpz:` clause
  pointing at your exceptions file. Measured on Unbound 1.22.0 with two zones loaded:
  the blocked name answers `NXDOMAIN` while the passthru name resolves normally.

Then prove the exception in the same way as the first check — resolve the name against
your own resolver and confirm it answers, and that the blocked sibling still does not.

**Report the entry.** A block that breaks something is a false positive and should be
fixed for every subscriber, not just yours. Open an issue with the domain, the file
that contains it and what it broke. Where the entry comes from a third-party feed the
correction belongs with that provider; this repository can still drop it from its own
output — through that service's `exclude_exact` or `exclude_suffix` policy, or by
removing a curated entry from `scripts/custom_domains.json` — and either way it goes
through the normal review.

## Request a Domain Addition

Additions go through a pull request against
[`scripts/custom_domains.json`](scripts/custom_domains.json) — the source
configuration the publisher generates `services/`, `security/` and `rpz/` from.

```json
{
  "example_service": {
    "category": "social_network",
    "name": "Example Service",
    "domains": ["example.com"]
  }
}
```

Use the registrable domain (`example.com`, not `www.example.com`) so the
generator applies its normal subdomain handling, and use an existing category.

Before submitting:

1. Confirm the domain is owned or operated by the requested service, and say why
   it should be blocked.
2. Include only domains that serve that service — no shared infrastructure, no
   unrelated lookalikes, no broad provider domains.
3. Edit the source JSON only. Never edit generated files under `services/`,
   `security/` or `rpz/`; the update workflow rebuilds them and the drift test
   will reject hand edits.
4. Run `python3 -m pytest -q` and `git diff --check` locally.
5. In the pull request, list the domains and category, give the evidence, and
   record what you ran.

Review covers ownership, scope, false-positive risk and the generated output.

## Report a Wrongly Blocked Domain

A domain that should resolve but does not is a bug here, not a fact of life. The
first question is always the same — which file blocks it — and it has an offline
answer:

```bash
python3 scripts/explain_domain.py example.com --ref origin/main
```

It reads the published feeds (no DNS, no network) and prints every entry that
matches the name or a parent of it, with the layer, the feed file and the feed's
own title. Trimmed example — the real answer for `example.com` also lists the
category and profile files that include it:

```
example.com (in origin/main)
  blocked by 2 published entries:
  - services/lists/malware/urlhaus.txt
      0.0.0.0 example.com   (URLhaus / malware)
  - rpz/lists/malware/urlhaus.rpz
      example.com CNAME .
  origin: an upstream list — fix it at the source, or except it in your own resolver;
  removing it here would be overwritten by the next publish
```

The `origin:` line decides who fixes it:

| Origin | What to do |
| --- | --- |
| `you own it — listed under <service> in scripts/custom_domains.json` | Open a pull request removing that domain from the service, exactly like the addition path above. |
| `an upstream list` | Correct it at the upstream project, or except it in your own resolver: `grep -v '^0\.0\.0\.0 example\.com$'` into a local copy. Editing the published file here is overwritten by the next publish. |
| `not in any published feed` | Nothing here blocks it — check the lists you added to your own resolver, and whether a parent domain is blocked. |

Open the [wrongly-blocked report form](https://github.com/nextgridit-team/DNS_Blocking/issues/new?template=feed_correction.yml)
with that output pasted in. `--json` gives the same answer for a script.

## Start Here

If you do not want to think about categories yet, start with one of these:

| Profile | Best For | File | Raw URL |
|---------|----------|------|---------|
| `Home Safe` | Most home users | [services/recommended/home_safe.txt](services/recommended/home_safe.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/services/recommended/home_safe.txt) |
| `Family` | Shared devices and kid-safe networks | [services/recommended/family.txt](services/recommended/family.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/services/recommended/family.txt) |
| `Aggressive` | Lock-it-down hosts blocking | [services/recommended/aggressive.txt](services/recommended/aggressive.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/services/recommended/aggressive.txt) |
| `Security` | Exact-host phishing and malware blocking | [security/recommended/security.txt](security/recommended/security.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/security/recommended/security.txt) |
| `Security RPZ` | Unbound / RPZ-capable resolvers | [rpz/recommended/security.rpz](rpz/recommended/security.rpz) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/rpz/recommended/security.rpz) |

## Why Trust This Repo

- Public Suffix List-aware normalization prevents junk outputs like bare `co.uk` or `gov.tw`.
- Repo-local source policies strip noisy shared infrastructure and known bad broad matches before lists are written.
- Generated outputs are validated for syntax, exclusion policy, and count drift on every run.
- Standard hosts, exact-host security, and RPZ outputs are built from the same source graph so they stay aligned.
- Hardening and active impersonation layers are split out, so more aggressive protection does not contaminate the default lists.

Quality and validation reports:
- [services/quality_report.json](services/quality_report.json)
- [security/quality_report.json](security/quality_report.json)
- [rpz/quality_report.json](rpz/quality_report.json)

## Per-Client Details

The three-step path is in [Quick Start](#quick-start); these are the exact
screens and files each client wants.

- **Pi-hole v6** — `Settings` → `Lists` → `Add` with the list address, type
  *Blocking* → save → `Tools` → `Update Gravity` (or `pihole -g`). v5: `Group
  Management` → `Adlists` instead of the first screen; everything after it is the
  same. Repo format: `services/…` or `security/…`.
- **AdGuard Home** — `Filters` → `DNS blocklists` → add a custom list → paste a
  hosts-list URL → save → refresh until `Rules` is non-zero.
- **Unbound** — take the RPZ profile or category file from [rpz](rpz/README.md)
  and point an `rpz:` clause at it; a hosts list will fail to parse as a zone.
  Reload after adding it.

## What’s Included

### [Services](services/README.md)
Standard hosts-style lists for broad compatibility and easier troubleshooting.

### [Security](security/README.md)
Exact-host security lists for phishing, malware, scams, dynamic DNS, and badware hosters.

### [RPZ](rpz/README.md)
Resolver-native policy zones for Unbound and other RPZ-aware DNS servers.

### [Hardening](hardening/README.md)
Optional DNSTwist-derived lookalike blocking and separate active impersonation review outputs.

### [Tunneling](tunneling/README.md)
VPN and proxy domain lists if you want to restrict common bypass routes.

## Optional Add-Ons

These are useful, but they are intentionally not the default starting point:

| Add-On | Why You’d Use It | File |
|--------|------------------|------|
| `DNS / VPN Bypass` | Block common DoH, VPN, and proxy-bypass endpoints | [services/categories/dns_bypass.txt](services/categories/dns_bypass.txt) |
| `URL Shorteners` | Reduce redirector and shortlink abuse | [services/categories/url_shortener.txt](services/categories/url_shortener.txt) |
| `Brand Impersonation` | DNSTwist-derived lookalike blocking | [hardening/categories/brand_impersonation.txt](hardening/categories/brand_impersonation.txt) |
| `Active Impersonation` | Conservatively promoted live impersonation blocklist | [hardening/active_impersonation/categories/active_impersonation.txt](hardening/active_impersonation/categories/active_impersonation.txt) |

## Notes

- If you are new here, start with one recommended profile, not ten category feeds.
- If something breaks, move down a level: `Aggressive` → `Family` → `Home Safe`.
- If you want source-level control, every generated layer also ships per-source files in its own README.

## Related Docs

- [Feed status: fresh, retained, quarantined, retired](FEED_STATUS.md)
- [Publishing policy for generated feeds](PUBLISHING_POLICY.md)
- [Prevent DNS bypassing](DNS_Bypass.md)
- [Services README](services/README.md)
- [Security README](security/README.md)
- [RPZ README](rpz/README.md)
- [Hardening README](hardening/README.md)
- [Active Impersonation Review](hardening/active_impersonation/README.md)
