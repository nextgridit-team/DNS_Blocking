# DNSTwist Hardening Lists

**Generated:** 2026-12-24 11:17:29 UTC

This section contains optional high-sensitivity blocklists generated from curated brand seeds with [dnstwist](https://github.com/elceef/dnstwist).

These lists are designed for **hardening against brand impersonation and typo-squatting**, not for normal service blocking. They are intentionally kept separate from the standard `services/` lists.

There is also a separate live-impersonation layer at [active_impersonation/README.md](active_impersonation/README.md). That stage scores live lookalike domains against the real brand sites, filters out canonical redirects to the real brand, and emits conservative exact-host blocking lists from the highest-confidence remaining findings.

Quick links:

- [Brand Impersonation Lists](#categories)
- [Active Impersonation Review](active_impersonation/README.md)

## What DNSTwist Does

`dnstwist` generates lookalike permutations for a brand domain and checks which ones appear to be live. That makes it useful for catching typo-squatting, homoglyph tricks, and brand impersonation domains.

## Important Notes

- **Aggressive by design** - these lists can block domains that are unrelated to your environment but happen to look like a protected brand
- **Exact hostnames are preserved** - these are not collapsed to registrable roots
- **Best used for high-risk brands** - identity providers, mail brands, payment brands, and collaboration tools
- **Review before broad deployment** - especially if you use wildcard-heavy allow/block policies

## Active Impersonation Review

If you want more than “this domain is a live DNSTwist permutation,” run `scripts/generate_active_impersonation.py` after the hardening lists are generated, or use the separate `Update Active Impersonation Review` workflow.

That stage:
- checks whether the real brand site is reachable
- fingerprints live lookalikes with lightweight HTTP, TLS, and content signals
- filters out typo domains that only redirect to the real brand
- writes both review artifacts and exact-host blocking lists under `hardening/active_impersonation/`

This is useful when you want actionable active-impersonation blocklists instead of auto-blocking every live permutation.

If you do not see generated review files under `hardening/active_impersonation/`, the most likely reason is that the separate review workflow has not run yet or has not committed a report yet.

## Generation Settings

- Source tool: [dnstwist](https://github.com/elceef/dnstwist)
- Mode: registered lookalike domains only
- Output format: hosts file (`0.0.0.0 hostname`)
- Concurrent seed jobs: `3`
- Nameservers: system/default resolver

## Running With Your Own Resolver

If you want DNSTwist to query a resolver you control, set `DNSTWIST_NAMESERVERS` or pass `--nameservers` when running the script. You can also raise `DNSTWIST_JOBS` to run multiple seed domains concurrently.

Example:

```bash
DNSTWIST_NAMESERVERS=127.0.0.1:5354 DNSTWIST_JOBS=2 python3 scripts/generate_twisted.py
```

That resolver must **not** be the filtering resolver these lists feed: a blocked candidate answers `0.0.0.0` there and DNSTwist reports it as unregistered. `deploy/build-resolver` runs a recursive unbound on `127.0.0.1:5354` (container-internal only) for exactly this job.

## Categories

| Category | Exact Hosts | All Targets | Covers Every Target? | File | Raw URL |
|----------|-------------|-------------|----------------------|------|---------|
| Brand Impersonation | 5,316 | 5,578 | no — 262 from Amazon | [brand_impersonation.txt](categories/brand_impersonation.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/categories/brand_impersonation.txt) |

`Exact Hosts` is what the category file serves and `All Targets` is what the same category serves across every per-target list added together. They differ when a target produced nothing this run and kept its previous list (see `Status` under Per-Target Lists): the category file is built from freshly collected names only, so it does not re-state those older names. **To block everything published for a category, subscribe to the per-target lists as well as the category file** — or subscribe to the per-target lists alone. Both numbers are in [`report.json`](report.json) as `served_count`, `union_count` and `missing_from_aggregate`.

## Per-Target Lists

`Exact Hosts` is what your subscription gets. `Status` says where it came from: `published` means this run rebuilt the list, `retained since <stamp>` means the run produced nothing live for that target and the previously published list is still the one being served — still blocking what it knew, not learning new names. Both numbers are in [`report.json`](report.json) as `count` (produced this run), `served_count` (in the file) and `retained_since`.

| Target | Seeds | Exact Hosts | Status | File | Raw URL |
|--------|-------|-------------|--------|------|---------|
| Adobe | 2 | 177 | published | [adobe.txt](lists/brand_impersonation/adobe.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/adobe.txt) |
| Amazon | 1 | 262 | retained since 2026-06-07 07:58:35 | [amazon.txt](lists/brand_impersonation/amazon.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/amazon.txt) |
| Apple | 2 | 330 | published | [apple.txt](lists/brand_impersonation/apple.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/apple.txt) |
| Atlassian | 1 | 41 | published | [atlassian.txt](lists/brand_impersonation/atlassian.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/atlassian.txt) |
| Auth0 | 1 | 183 | published | [auth0.txt](lists/brand_impersonation/auth0.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/auth0.txt) |
| Box | 1 | 96 | published | [box.txt](lists/brand_impersonation/box.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/box.txt) |
| Cloudflare | 1 | 149 | published | [cloudflare.txt](lists/brand_impersonation/cloudflare.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/cloudflare.txt) |
| Coinbase | 1 | 236 | published | [coinbase.txt](lists/brand_impersonation/coinbase.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/coinbase.txt) |
| DHL | 1 | 96 | published | [dhl.txt](lists/brand_impersonation/dhl.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/dhl.txt) |
| Docker | 1 | 79 | published | [docker.txt](lists/brand_impersonation/docker.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/docker.txt) |
| DocuSign | 1 | 85 | published | [docusign.txt](lists/brand_impersonation/docusign.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/docusign.txt) |
| Dropbox | 2 | 100 | published | [dropbox.txt](lists/brand_impersonation/dropbox.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/dropbox.txt) |
| Duo | 1 | 98 | published | [duo.txt](lists/brand_impersonation/duo.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/duo.txt) |
| FedEx | 1 | 125 | published | [fedex.txt](lists/brand_impersonation/fedex.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/fedex.txt) |
| Figma | 1 | 75 | published | [figma.txt](lists/brand_impersonation/figma.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/figma.txt) |
| GitHub | 1 | 148 | published | [github.txt](lists/brand_impersonation/github.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/github.txt) |
| GitLab | 1 | 64 | published | [gitlab.txt](lists/brand_impersonation/gitlab.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/gitlab.txt) |
| Google | 2 | 512 | published | [google.txt](lists/brand_impersonation/google.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/google.txt) |
| Intuit | 1 | 129 | published | [intuit.txt](lists/brand_impersonation/intuit.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/intuit.txt) |
| Jira | 1 | 89 | published | [jira.txt](lists/brand_impersonation/jira.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/jira.txt) |
| Microsoft | 5 | 879 | published | [microsoft.txt](lists/brand_impersonation/microsoft.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/microsoft.txt) |
| Notion | 1 | 7 | published | [notion.txt](lists/brand_impersonation/notion.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/notion.txt) |
| Okta | 1 | 102 | published | [okta.txt](lists/brand_impersonation/okta.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/okta.txt) |
| OneLogin | 1 | 20 | published | [onelogin.txt](lists/brand_impersonation/onelogin.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/onelogin.txt) |
| PayPal | 1 | 200 | published | [paypal.txt](lists/brand_impersonation/paypal.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/paypal.txt) |
| Ping Identity | 1 | 29 | published | [pingidentity.txt](lists/brand_impersonation/pingidentity.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/pingidentity.txt) |
| QuickBooks | 1 | 164 | published | [quickbooks.txt](lists/brand_impersonation/quickbooks.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/quickbooks.txt) |
| Salesforce | 1 | 103 | published | [salesforce.txt](lists/brand_impersonation/salesforce.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/salesforce.txt) |
| ServiceNow | 1 | 34 | published | [servicenow.txt](lists/brand_impersonation/servicenow.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/servicenow.txt) |
| Shopify | 1 | 83 | published | [shopify.txt](lists/brand_impersonation/shopify.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/shopify.txt) |
| Slack | 1 | 91 | published | [slack.txt](lists/brand_impersonation/slack.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/slack.txt) |
| Stripe | 1 | 96 | published | [stripe.txt](lists/brand_impersonation/stripe.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/stripe.txt) |
| Trello | 1 | 61 | published | [trello.txt](lists/brand_impersonation/trello.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/trello.txt) |
| TurboTax | 1 | 144 | published | [turbotax.txt](lists/brand_impersonation/turbotax.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/turbotax.txt) |
| UPS | 1 | 93 | published | [ups.txt](lists/brand_impersonation/ups.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/ups.txt) |
| USPS | 1 | 91 | published | [usps.txt](lists/brand_impersonation/usps.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/usps.txt) |
| Venmo | 1 | 70 | published | [venmo.txt](lists/brand_impersonation/venmo.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/venmo.txt) |
| Zendesk | 1 | 55 | published | [zendesk.txt](lists/brand_impersonation/zendesk.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/zendesk.txt) |
| Zoom | 1 | 75 | published | [zoom.txt](lists/brand_impersonation/zoom.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/zoom.txt) |
| eBay | 1 | 114 | published | [ebay.txt](lists/brand_impersonation/ebay.txt) | [Raw](https://raw.githubusercontent.com/nextgridit-team/DNS_Blocking/main/hardening/lists/brand_impersonation/ebay.txt) |

## Recommended Use

1. Start with one or two brands you care about most
2. Watch DNS logs for a while before applying the aggregated category
3. Prefer a resolver you control so DNSTwist lookups are consistent and fast
4. Treat this as a security hardening layer, not a replacement for the main phishing lists
