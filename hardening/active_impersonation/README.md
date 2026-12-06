# Active Impersonation Review

**Generated:** 2026-10-11T11:45:57.150397+00:00

This stage scores live DNSTwist lookalike domains against the real brand sites using lightweight fingerprinting, then emits conservative blocking lists from only the highest-confidence non-canonical findings.

Quick links:

- [Back to Hardening](../README.md)
- [Back to Repo Root](../../README.md)

## What This Means

- **HIGH_MATCH** - the candidate looks materially like the baseline and deserves immediate review
- **MEDIUM_MATCH** - some signals line up, but it still needs analyst judgment
- **LOW_MATCH / INCONCLUSIVE** - weak resemblance or not enough content to decide
- **OFFLINE / ERROR** - the candidate did not respond cleanly during this run

Domains that only canonical-redirect to the real brand are filtered out of the visible findings and are **not** added to the blocking lists.

## Settings

- Targets audited: `40`
- Candidate domains audited: `5686`
- Visible findings kept: `5279`
- Canonical brand redirects filtered out: `407`
- Blocklist entries emitted: `0`
- Max workers: `10`
- Target jobs: `2`
- Connect timeout: `3.0` seconds
- Read timeout: `5.0` seconds
- Max response bytes: `262144`
- Max domains per target: `unlimited`
- TSV report: [results.tsv](results.tsv)
- JSON report: [report.json](report.json)
- Aggregated hosts blocklist: [categories/active_impersonation.txt](categories/active_impersonation.txt)
- Aggregated RPZ blocklist: [categories/active_impersonation.rpz](categories/active_impersonation.rpz)

## Promotion Rule

- Rule: A visible finding is promoted to the blocklists only when its status is HIGH_MATCH (score >= 6) and it does not canonical-redirect to the real brand. MEDIUM_MATCH findings (score >= 3) are written to the analyst review queue instead of the blocklists.
- Promotion status this run: `no_promotions`
- Last promoted count: `0` blocklist domain(s) from `5279` visible finding(s)
- Last review queue count: `10` domain(s) awaiting analyst judgment
- Review queue artifacts: [review_queue/review_candidates.txt](review_queue/review_candidates.txt), [review_queue/review_candidates.rpz](review_queue/review_candidates.rpz)

> No promotions this cycle: 0 of 5279 visible finding(s) reached HIGH_MATCH (score >= 6); 10 MEDIUM_MATCH finding(s) are queued in the review queue for analyst judgment.

## Overall Summary

| HIGH | MEDIUM | LOW | INCONCLUSIVE | OFFLINE | ERROR |
|------|--------|-----|--------------|---------|-------|
| 0 | 10 | 1917 | 1007 | 2345 | 0 |

## Blocking Lists

Only `HIGH_MATCH` domains (score >= 6) that do **not** canonical-redirect to the real brand are added to these exact-host blocklists.

| Output | Entries | File |
|--------|---------|------|
| Hosts | 0 | [categories/active_impersonation.txt](categories/active_impersonation.txt) |
| RPZ | 0 | [categories/active_impersonation.rpz](categories/active_impersonation.rpz) |
| Review queue (not blocked) | 10 | [review_queue/review_candidates.txt](review_queue/review_candidates.txt) |

## Per-Target Summary

| Target | Seeds | Audited | Visible | Blocklist | Review Queue | Filtered Redirects | High | Medium | Low | Offline | Errors | Note |
|--------|-------|---------|---------|-----------|--------------|--------------------|------|--------|-----|---------|--------|------|
| Adobe | 2 | 181 | 139 | 0 | 1 | 42 | 0 | 1 | 77 | 41 | 0 |  |
| Amazon | 1 | 262 | 122 | 0 | 0 | 140 | 0 | 0 | 33 | 80 | 0 |  |
| Apple | 2 | 350 | 333 | 0 | 0 | 17 | 0 | 0 | 122 | 164 | 0 |  |
| Atlassian | 1 | 47 | 42 | 0 | 0 | 5 | 0 | 0 | 13 | 19 | 0 |  |
| Auth0 | 1 | 187 | 183 | 0 | 0 | 4 | 0 | 0 | 5 | 73 | 0 |  |
| Box | 1 | 103 | 103 | 0 | 0 | 0 | 0 | 0 | 73 | 27 | 0 |  |
| Cloudflare | 1 | 172 | 170 | 0 | 0 | 2 | 0 | 0 | 28 | 128 | 0 |  |
| Coinbase | 1 | 255 | 255 | 0 | 0 | 0 | 0 | 0 | 18 | 50 | 0 |  |
| DHL | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| Docker | 1 | 87 | 87 | 0 | 0 | 0 | 0 | 0 | 46 | 32 | 0 |  |
| DocuSign | 1 | 90 | 85 | 0 | 0 | 5 | 0 | 0 | 28 | 46 | 0 |  |
| Dropbox | 2 | 132 | 131 | 0 | 0 | 1 | 0 | 0 | 48 | 73 | 0 |  |
| Duo | 1 | 118 | 118 | 0 | 0 | 0 | 0 | 0 | 72 | 29 | 0 |  |
| FedEx | 1 | 118 | 118 | 0 | 0 | 0 | 0 | 0 | 39 | 71 | 0 |  |
| Figma | 1 | 81 | 81 | 0 | 0 | 0 | 0 | 0 | 44 | 24 | 0 |  |
| GitHub | 1 | 156 | 150 | 0 | 0 | 6 | 0 | 0 | 59 | 57 | 0 |  |
| GitLab | 1 | 80 | 80 | 0 | 0 | 0 | 0 | 0 | 38 | 36 | 0 |  |
| Google | 2 | 561 | 550 | 0 | 9 | 11 | 0 | 9 | 155 | 319 | 0 |  |
| Intuit | 1 | 140 | 140 | 0 | 0 | 0 | 0 | 0 | 50 | 67 | 0 |  |
| Jira | 1 | 100 | 100 | 0 | 0 | 0 | 0 | 0 | 66 | 23 | 0 |  |
| Microsoft | 5 | 929 | 860 | 0 | 0 | 69 | 0 | 0 | 335 | 405 | 0 |  |
| Notion | 1 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 6 | 5 | 0 |  |
| Okta | 1 | 110 | 109 | 0 | 0 | 1 | 0 | 0 | 60 | 30 | 0 |  |
| OneLogin | 1 | 31 | 31 | 0 | 0 | 0 | 0 | 0 | 7 | 19 | 0 |  |
| PayPal | 1 | 213 | 205 | 0 | 0 | 8 | 0 | 0 | 59 | 47 | 0 |  |
| Ping Identity | 1 | 31 | 31 | 0 | 0 | 0 | 0 | 0 | 1 | 29 | 0 |  |
| QuickBooks | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| Salesforce | 1 | 119 | 104 | 0 | 0 | 15 | 0 | 0 | 25 | 58 | 0 |  |
| ServiceNow | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| Shopify | 1 | 183 | 148 | 0 | 0 | 35 | 0 | 0 | 78 | 52 | 0 |  |
| Slack | 1 | 90 | 90 | 0 | 0 | 0 | 0 | 0 | 47 | 25 | 0 |  |
| Stripe | 1 | 99 | 93 | 0 | 0 | 6 | 0 | 0 | 44 | 39 | 0 |  |
| Trello | 1 | 61 | 60 | 0 | 0 | 1 | 0 | 0 | 29 | 18 | 0 |  |
| TurboTax | 1 | 151 | 127 | 0 | 0 | 24 | 0 | 0 | 28 | 90 | 0 |  |
| UPS | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| USPS | 1 | 98 | 98 | 0 | 0 | 0 | 0 | 0 | 59 | 27 | 0 |  |
| Venmo | 1 | 73 | 72 | 0 | 0 | 1 | 0 | 0 | 30 | 23 | 0 |  |
| Zendesk | 1 | 58 | 56 | 0 | 0 | 2 | 0 | 0 | 22 | 25 | 0 |  |
| Zoom | 1 | 81 | 81 | 0 | 0 | 0 | 0 | 0 | 32 | 40 | 0 |  |
| eBay | 1 | 127 | 115 | 0 | 0 | 12 | 0 | 0 | 41 | 54 | 0 |  |

## Per-Target Blocking Lists

No block-worthy domains were emitted in this run.

## Top Suspicious Matches

| Target | Domain | Status | Score | Baseline | Redirect | Title | Content |
|--------|--------|--------|-------|----------|----------|-------|---------|
| Adobe | `acrodat.com` | MEDIUM_MATCH | 3 | `adobe.com` | `forsale.godaddy.com` | 1.00 | 0.34 |
| Google | `xn--gool-dxa1756b.com` | MEDIUM_MATCH | 3 | `google.com` | `xn--gool-dxa1756b.com` | 1.00 | 0.11 |
| Google | `xn--gogle-1ta.com` | MEDIUM_MATCH | 3 | `google.com` | `xn--gogle-1ta.com` | 1.00 | 0.09 |
| Google | `xn--ooge-21a88g.com` | MEDIUM_MATCH | 3 | `google.com` | `xn--ooge-21a88g.com` | 1.00 | 0.09 |
| Google | `xn--googl-lsa.com` | MEDIUM_MATCH | 3 | `google.com` | `xn--googl-lsa.com` | 1.00 | 0.08 |
| Google | `xn--gogl-jpa1d.com` | MEDIUM_MATCH | 3 | `google.com` | `xn--gogl-jpa1d.com` | 1.00 | 0.07 |
| Google | `xn--googl-9cc.com` | MEDIUM_MATCH | 3 | `google.com` | `xn--googl-9cc.com` | 1.00 | 0.06 |
| Google | `xn--gogle-g91b.com` | MEDIUM_MATCH | 3 | `google.com` | `xn--gogle-g91b.com` | 1.00 | 0.04 |
| Google | `xn--ooge-9wa5r.com` | MEDIUM_MATCH | 3 | `google.com` | `xn--ooge-9wa5r.com` | 1.00 | 0.03 |
| Google | `xn--gogl-epa1d.com` | MEDIUM_MATCH | 3 | `google.com` | `gg0.io` | 1.00 | 0.02 |

## Operational Notes

1. Canonical redirects to the real brand are intentionally excluded from both the report rows and the blocklists
2. The blocking lists are conservative and only include `HIGH_MATCH` domains (score >= 6)
3. `MEDIUM_MATCH` findings are written to the review queue (see the Promotion Rule section) and must be reviewed manually before promoting them anywhere
4. A run that promotes nothing records an explicit `no_promotions` status in `report.json` and this README instead of silently publishing an unexplained empty feed
5. Re-run the report when you regenerate hardening lists or change target coverage
