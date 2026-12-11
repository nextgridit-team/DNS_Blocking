# 🛡️ DNS Filters & Blocking Lists
![Auto Update](https://img.shields.io/badge/Update-Automated-success)
[![Update](https://github.com/nextgridit-team/DNS_Blocking/actions/workflows/update.yml/badge.svg)](https://github.com/nextgridit-team/DNS_Blocking/actions/workflows/update.yml)
![License](https://img.shields.io/github/license/nextgridit-team/DNS_Blocking)
![Lists](https://img.shields.io/badge/Lists-1200%2B-blue)
![Last Updated](https://img.shields.io/github/last-commit/nextgridit-team/DNS_Blocking)

Public DNS blocklists for people who want a practical one-stop shop instead of hunting down a dozen separate feeds.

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

## Install In 60 Seconds

### Pi-hole
1. Go to `Settings` → `Blocklists`
2. Paste one of the raw URLs above
3. Save and run gravity

### AdGuard Home
1. Go to `Filters` → `DNS blocklists`
2. Add a custom blocklist
3. Paste one of the raw URLs above

### Unbound
1. Use the RPZ profile or category file under [rpz](rpz/README.md)
2. Include it from your RPZ config
3. Reload Unbound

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
