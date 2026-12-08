# Active Impersonation Review

**Generated:** 2026-12-08T00:22:31.749788+00:00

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
- Visible findings kept: `5308`
- Canonical brand redirects filtered out: `378`
- Blocklist entries emitted: `80`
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
- Promotion status this run: `promoted`
- Last promoted count: `80` blocklist domain(s) from `5308` visible finding(s)
- Last review queue count: `117` domain(s) awaiting analyst judgment
- Review queue artifacts: [review_queue/review_candidates.txt](review_queue/review_candidates.txt), [review_queue/review_candidates.rpz](review_queue/review_candidates.rpz)

> Promoted 80 HIGH_MATCH domain(s) to the blocklists; 117 finding(s) are queued for analyst review.

## Overall Summary

| HIGH | MEDIUM | LOW | INCONCLUSIVE | OFFLINE | ERROR |
|------|--------|-----|--------------|---------|-------|
| 80 | 117 | 2602 | 1692 | 817 | 0 |

## Blocking Lists

Only `HIGH_MATCH` domains (score >= 6) that do **not** canonical-redirect to the real brand are added to these exact-host blocklists.

| Output | Entries | File |
|--------|---------|------|
| Hosts | 80 | [categories/active_impersonation.txt](categories/active_impersonation.txt) |
| RPZ | 80 | [categories/active_impersonation.rpz](categories/active_impersonation.rpz) |
| Review queue (not blocked) | 117 | [review_queue/review_candidates.txt](review_queue/review_candidates.txt) |

## Per-Target Summary

| Target | Seeds | Audited | Visible | Blocklist | Review Queue | Filtered Redirects | High | Medium | Low | Offline | Errors | Note |
|--------|-------|---------|---------|-----------|--------------|--------------------|------|--------|-----|---------|--------|------|
| Adobe | 2 | 181 | 138 | 0 | 1 | 43 | 0 | 1 | 89 | 13 | 0 |  |
| Amazon | 1 | 262 | 122 | 0 | 0 | 140 | 0 | 0 | 36 | 12 | 0 |  |
| Apple | 2 | 350 | 332 | 0 | 0 | 18 | 0 | 0 | 126 | 58 | 0 |  |
| Atlassian | 1 | 47 | 42 | 0 | 0 | 5 | 0 | 0 | 22 | 4 | 0 |  |
| Auth0 | 1 | 187 | 183 | 0 | 0 | 4 | 0 | 0 | 74 | 1 | 0 |  |
| Box | 1 | 103 | 103 | 0 | 0 | 0 | 0 | 0 | 86 | 13 | 0 |  |
| Cloudflare | 1 | 172 | 169 | 0 | 0 | 3 | 0 | 0 | 148 | 14 | 0 |  |
| Coinbase | 1 | 255 | 255 | 0 | 0 | 0 | 0 | 0 | 63 | 8 | 0 |  |
| DHL | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| Docker | 1 | 87 | 87 | 0 | 0 | 0 | 0 | 0 | 51 | 14 | 0 |  |
| DocuSign | 1 | 90 | 85 | 0 | 0 | 5 | 0 | 0 | 39 | 17 | 0 |  |
| Dropbox | 2 | 132 | 131 | 0 | 0 | 1 | 0 | 0 | 97 | 25 | 0 |  |
| Duo | 1 | 118 | 118 | 0 | 0 | 0 | 0 | 0 | 75 | 7 | 0 |  |
| FedEx | 1 | 118 | 118 | 0 | 0 | 0 | 0 | 0 | 4 | 17 | 0 |  |
| Figma | 1 | 81 | 81 | 0 | 0 | 0 | 0 | 0 | 48 | 10 | 0 |  |
| GitHub | 1 | 156 | 150 | 0 | 0 | 6 | 0 | 0 | 77 | 24 | 0 |  |
| GitLab | 1 | 80 | 80 | 0 | 0 | 0 | 0 | 0 | 67 | 8 | 0 |  |
| Google | 2 | 561 | 549 | 0 | 9 | 12 | 0 | 9 | 182 | 80 | 0 |  |
| Intuit | 1 | 140 | 140 | 0 | 0 | 0 | 0 | 0 | 75 | 17 | 0 |  |
| Jira | 1 | 100 | 100 | 0 | 0 | 0 | 0 | 0 | 65 | 14 | 0 |  |
| Microsoft | 5 | 929 | 862 | 80 | 106 | 67 | 80 | 106 | 392 | 185 | 0 |  |
| Notion | 1 | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 12 | 0 | 0 |  |
| Okta | 1 | 110 | 109 | 0 | 0 | 1 | 0 | 0 | 84 | 10 | 0 |  |
| OneLogin | 1 | 31 | 31 | 0 | 0 | 0 | 0 | 0 | 9 | 5 | 0 |  |
| PayPal | 1 | 213 | 205 | 0 | 1 | 8 | 0 | 1 | 66 | 24 | 0 |  |
| Ping Identity | 1 | 31 | 31 | 0 | 0 | 0 | 0 | 0 | 1 | 25 | 0 |  |
| QuickBooks | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| Salesforce | 1 | 119 | 104 | 0 | 0 | 15 | 0 | 0 | 33 | 27 | 0 |  |
| ServiceNow | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| Shopify | 1 | 183 | 180 | 0 | 0 | 3 | 0 | 0 | 156 | 11 | 0 |  |
| Slack | 1 | 90 | 90 | 0 | 0 | 0 | 0 | 0 | 57 | 9 | 0 |  |
| Stripe | 1 | 99 | 93 | 0 | 0 | 6 | 0 | 0 | 48 | 17 | 0 |  |
| Trello | 1 | 61 | 60 | 0 | 0 | 1 | 0 | 0 | 38 | 12 | 0 |  |
| TurboTax | 1 | 151 | 127 | 0 | 0 | 24 | 0 | 0 | 36 | 55 | 0 |  |
| UPS | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| USPS | 1 | 98 | 98 | 0 | 0 | 0 | 0 | 0 | 63 | 12 | 0 |  |
| Venmo | 1 | 73 | 72 | 0 | 0 | 1 | 0 | 0 | 41 | 10 | 0 |  |
| Zendesk | 1 | 58 | 56 | 0 | 0 | 2 | 0 | 0 | 40 | 10 | 0 |  |
| Zoom | 1 | 81 | 81 | 0 | 0 | 0 | 0 | 0 | 48 | 24 | 0 |  |
| eBay | 1 | 127 | 114 | 0 | 0 | 13 | 0 | 0 | 54 | 25 | 0 |  |

## Per-Target Blocking Lists

| Target | Entries | Hosts | RPZ |
|--------|---------|-------|-----|
| Microsoft | 80 | [lists/microsoft.txt](lists/microsoft.txt) | [lists/microsoft.rpz](lists/microsoft.rpz) |

## Top Suspicious Matches

| Target | Domain | Status | Score | Baseline | Redirect | Title | Content |
|--------|--------|--------|-------|----------|----------|-------|---------|
| Microsoft | `mecrosoftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `mecrosoftonline.com` | 0.98 | 0.98 |
| Microsoft | `microsoftofline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftofline.com` | 0.98 | 0.98 |
| Microsoft | `microsoftonline2.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftonline2.com` | 0.99 | 0.98 |
| Microsoft | `microsoftonlined.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftonlined.com` | 0.99 | 0.98 |
| Microsoft | `microsoftonlinme.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftonlinme.com` | 0.99 | 0.98 |
| Microsoft | `microsorftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsorftonline.com` | 0.99 | 0.98 |
| Microsoft | `microsotftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsotftonline.com` | 0.99 | 0.98 |
| Microsoft | `micrtosoftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `micrtosoftonline.com` | 0.99 | 0.98 |
| Microsoft | `micrusoftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `micrusoftonline.com` | 0.98 | 0.98 |
| Microsoft | `mucrosoftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `mucrosoftonline.com` | 0.98 | 0.98 |
| Microsoft | `nicrosoftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `nicrosoftonline.com` | 0.98 | 0.98 |
| Microsoft | `nnicrosoftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `nnicrosoftonline.com` | 0.97 | 0.98 |
| Microsoft | `microsof5.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsof5.com` | 0.92 | 0.97 |
| Microsoft | `microsof6.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsof6.com` | 0.92 | 0.97 |
| Microsoft | `microsofct.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsofct.com` | 0.93 | 0.97 |
| Microsoft | `microsoft0niine.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoft0niine.com` | 0.96 | 0.97 |
| Microsoft | `microsoft0nllne.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoft0nllne.com` | 0.96 | 0.97 |
| Microsoft | `microsoft1.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoft1.com` | 0.93 | 0.97 |
| Microsoft | `microsoft3.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoft3.com` | 0.93 | 0.97 |
| Microsoft | `microsoft8.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoft8.com` | 0.93 | 0.97 |
| Microsoft | `microsoftb.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftb.com` | 0.93 | 0.97 |
| Microsoft | `microsoftf.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftf.com` | 0.93 | 0.97 |
| Microsoft | `microsofti.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsofti.com` | 0.95 | 0.97 |
| Microsoft | `microsofton1ine.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsofton1ine.com` | 0.98 | 0.97 |
| Microsoft | `microsoftonlinei.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftonlinei.com` | 0.99 | 0.97 |

## Operational Notes

1. Canonical redirects to the real brand are intentionally excluded from both the report rows and the blocklists
2. The blocking lists are conservative and only include `HIGH_MATCH` domains (score >= 6)
3. `MEDIUM_MATCH` findings are written to the review queue (see the Promotion Rule section) and must be reviewed manually before promoting them anywhere
4. A run that promotes nothing records an explicit `no_promotions` status in `report.json` and this README instead of silently publishing an unexplained empty feed
5. Re-run the report when you regenerate hardening lists or change target coverage
