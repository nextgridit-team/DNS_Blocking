# 🛡️ DNS Filters & Blocking Lists
![Auto Update](https://img.shields.io/badge/Update-Automated-success)
[![Update](https://github.com/nextgridit-team/DNS_Blocking/actions/workflows/update.yml/badge.svg)](https://github.com/nextgridit-team/DNS_Blocking/actions/workflows/update.yml)
![License](https://img.shields.io/github/license/nextgridit-team/DNS_Blocking)
![Lists](https://img.shields.io/badge/Lists-1200%2B-blue)
![Last Updated](https://img.shields.io/github/last-commit/nextgridit-team/DNS_Blocking)

Public DNS blocklists for people who want a practical one-stop shop instead of hunting down a dozen separate feeds.

Choose a feed for your resolver and watch a first subscription on the [DNS Blocking product page](https://www.nextgridit.com/products/dns-blocking/).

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

A 21-second screen recording of a real shell session against these published
feeds: read the build date, add the URL once, check a host, roll back. It uses
only reserved `example.*` hostnames and read-only requests.

[![Terminal walkthrough: subscribe, verify, roll back](docs/media/walkthrough-poster.png)](docs/media/walkthrough.mp4)

- Video: [`docs/media/walkthrough.mp4`](docs/media/walkthrough.mp4) — H.264,
  1024×600, 21 s, 56 KB. Silent by design: every instruction is on-screen text,
  light grey on a near-black background (about 15:1 contrast).
- Diagram: [`docs/media/subscription-flow.svg`](docs/media/subscription-flow.svg)
  — scalable, with a `<title>`/`<desc>` summary for screen readers and a written
  text alternative in [Subscription Flow](#subscription-flow).

## Quick Start

One feed, one client, about a minute:

1. Pick a single recommended URL from [Start Here](#start-here). Every feed
   lives under the same stable base,
   `https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main`,
   so only the path changes between profiles.
2. Paste it into one client: Pi-hole → `Settings` → `Blocklists`; AdGuard Home
   → `Filters` → `DNS blocklists`; Unbound → an RPZ `zone` line.
3. Confirm it arrived: `curl -fsSL "<url>" | head -3` prints the build date, and
   `curl -fsSL "<url>" | grep -c '^0\.0\.0\.0 '` counts the entries you are
   actually serving.

Nothing in this guide writes to a resolver for you, and no step needs write
access to this repository.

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
   and `rpz/` daily on the `main` branch. The feed is committed, not served
   live.
2. **Stable URLs** — the `main` URL always points at the newest build; a
   commit-pinned URL points at one frozen build. Neither address ever changes.
3. **Resolver** — Pi-hole, AdGuard Home or Unbound subscribes to one of those
   URLs and refreshes it on its own schedule.
4. **Verify** — the feed header carries its generation date, and any hostname
   can be checked against the downloaded file with a single `grep`.
5. **Roll back** — switch to a pinned URL, or remove the URL and refresh once.
   Clients keep seeing the resolver's current answer throughout.


## Machine-Readable Docs

If you are indexing or summarizing this repository with an LLM, start here:

- [llms.txt](llms.txt)
- [llms-full.txt](llms-full.txt)
- [repo-index.json](repo-index.json)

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

- **Pi-hole** — `Settings` → `Blocklists` → add the URL → save → run gravity.
- **AdGuard Home** — `Filters` → `DNS blocklists` → add a custom list → paste
  the URL → save.
- **Unbound** — take the RPZ profile or category file from [rpz](rpz/README.md),
  include it from your RPZ config as a `zone`, and reload.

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

- [Publishing policy for generated feeds](PUBLISHING_POLICY.md)
- [Prevent DNS bypassing](DNS_Bypass.md)
- [Services README](services/README.md)
- [Security README](security/README.md)
- [RPZ README](rpz/README.md)
- [Hardening README](hardening/README.md)
- [Active Impersonation Review](hardening/active_impersonation/README.md)
