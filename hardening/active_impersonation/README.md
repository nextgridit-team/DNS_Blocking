# Active Impersonation Review

**Generated:** 2026-12-12T21:11:53.246891+00:00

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
- Candidate domains audited: `5198`
- Visible findings kept: `4819`
- Canonical brand redirects filtered out: `379`
- Blocklist entries emitted: `32`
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
- Last promoted count: `32` blocklist domain(s) from `4819` visible finding(s)
- Last review queue count: `61` domain(s) awaiting analyst judgment
- Review queue artifacts: [review_queue/review_candidates.txt](review_queue/review_candidates.txt), [review_queue/review_candidates.rpz](review_queue/review_candidates.rpz)

> Promoted 32 HIGH_MATCH domain(s) to the blocklists; 61 finding(s) are queued for analyst review.

## Overall Summary

| HIGH | MEDIUM | LOW | INCONCLUSIVE | OFFLINE | ERROR |
|------|--------|-----|--------------|---------|-------|
| 32 | 61 | 2557 | 1181 | 988 | 0 |

## Blocking Lists

Only `HIGH_MATCH` domains (score >= 6) that do **not** canonical-redirect to the real brand are added to these exact-host blocklists.

| Output | Entries | File |
|--------|---------|------|
| Hosts | 32 | [categories/active_impersonation.txt](categories/active_impersonation.txt) |
| RPZ | 32 | [categories/active_impersonation.rpz](categories/active_impersonation.rpz) |
| Review queue (not blocked) | 61 | [review_queue/review_candidates.txt](review_queue/review_candidates.txt) |

## Per-Target Summary

| Target | Seeds | Audited | Visible | Blocklist | Review Queue | Filtered Redirects | High | Medium | Low | Offline | Errors | Note |
|--------|-------|---------|---------|-----------|--------------|--------------------|------|--------|-----|---------|--------|------|
| Adobe | 2 | 177 | 134 | 0 | 1 | 43 | 0 | 1 | 95 | 13 | 0 |  |
| Amazon | 1 | 262 | 122 | 0 | 0 | 140 | 0 | 0 | 36 | 12 | 0 |  |
| Apple | 2 | 329 | 311 | 0 | 0 | 18 | 0 | 0 | 132 | 80 | 0 |  |
| Atlassian | 1 | 40 | 35 | 0 | 0 | 5 | 0 | 0 | 21 | 6 | 0 |  |
| Auth0 | 1 | 184 | 180 | 0 | 0 | 4 | 0 | 0 | 71 | 1 | 0 |  |
| Box | 1 | 96 | 96 | 0 | 0 | 0 | 0 | 0 | 76 | 15 | 0 |  |
| Cloudflare | 1 | 150 | 147 | 0 | 0 | 3 | 0 | 0 | 123 | 19 | 0 |  |
| Coinbase | 1 | 236 | 236 | 2 | 0 | 0 | 2 | 0 | 41 | 14 | 0 |  |
| DHL | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| Docker | 1 | 78 | 78 | 0 | 0 | 0 | 0 | 0 | 53 | 15 | 0 |  |
| DocuSign | 1 | 87 | 82 | 0 | 0 | 5 | 0 | 0 | 36 | 28 | 0 |  |
| Dropbox | 2 | 100 | 99 | 0 | 0 | 1 | 0 | 0 | 67 | 27 | 0 |  |
| Duo | 1 | 98 | 98 | 0 | 0 | 0 | 0 | 0 | 78 | 9 | 0 |  |
| FedEx | 1 | 125 | 125 | 0 | 0 | 0 | 0 | 0 | 52 | 20 | 0 |  |
| Figma | 1 | 75 | 75 | 0 | 0 | 0 | 0 | 0 | 52 | 13 | 0 |  |
| GitHub | 1 | 148 | 142 | 0 | 0 | 6 | 0 | 0 | 82 | 31 | 0 |  |
| GitLab | 1 | 65 | 65 | 0 | 0 | 0 | 0 | 0 | 52 | 10 | 0 |  |
| Google | 2 | 508 | 496 | 0 | 10 | 12 | 0 | 10 | 201 | 98 | 0 |  |
| Intuit | 1 | 128 | 128 | 0 | 0 | 0 | 0 | 0 | 67 | 27 | 0 |  |
| Jira | 1 | 90 | 90 | 0 | 0 | 0 | 0 | 0 | 70 | 13 | 0 |  |
| Microsoft | 5 | 886 | 818 | 30 | 48 | 68 | 30 | 48 | 451 | 234 | 0 |  |
| Notion | 1 | 7 | 7 | 0 | 0 | 0 | 0 | 0 | 7 | 0 | 0 |  |
| Okta | 1 | 102 | 101 | 0 | 0 | 1 | 0 | 0 | 75 | 11 | 0 |  |
| OneLogin | 1 | 20 | 20 | 0 | 0 | 0 | 0 | 0 | 12 | 4 | 0 |  |
| PayPal | 1 | 200 | 192 | 0 | 2 | 8 | 0 | 2 | 73 | 28 | 0 |  |
| Ping Identity | 1 | 29 | 29 | 0 | 0 | 0 | 0 | 0 | 2 | 25 | 0 |  |
| QuickBooks | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| Salesforce | 1 | 101 | 86 | 0 | 0 | 15 | 0 | 0 | 41 | 29 | 0 |  |
| ServiceNow | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| Shopify | 1 | 82 | 79 | 0 | 0 | 3 | 0 | 0 | 52 | 11 | 0 |  |
| Slack | 1 | 91 | 91 | 0 | 0 | 0 | 0 | 0 | 60 | 13 | 0 |  |
| Stripe | 1 | 95 | 89 | 0 | 0 | 6 | 0 | 0 | 51 | 18 | 0 |  |
| Trello | 1 | 62 | 61 | 0 | 0 | 1 | 0 | 0 | 43 | 11 | 0 |  |
| TurboTax | 1 | 144 | 120 | 0 | 0 | 24 | 0 | 0 | 42 | 58 | 0 |  |
| UPS | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | Skipped target because no reachable baselines were available. |
| USPS | 1 | 92 | 92 | 0 | 0 | 0 | 0 | 0 | 69 | 12 | 0 |  |
| Venmo | 1 | 71 | 70 | 0 | 0 | 1 | 0 | 0 | 43 | 13 | 0 |  |
| Zendesk | 1 | 51 | 49 | 0 | 0 | 2 | 0 | 0 | 32 | 15 | 0 |  |
| Zoom | 1 | 75 | 75 | 0 | 0 | 0 | 0 | 0 | 39 | 28 | 0 |  |
| eBay | 1 | 114 | 101 | 0 | 0 | 13 | 0 | 0 | 60 | 27 | 0 |  |

## Per-Target Blocking Lists

| Target | Entries | Hosts | RPZ |
|--------|---------|-------|-----|
| Coinbase | 2 | [lists/coinbase.txt](lists/coinbase.txt) | [lists/coinbase.rpz](lists/coinbase.rpz) |
| Microsoft | 30 | [lists/microsoft.txt](lists/microsoft.txt) | [lists/microsoft.rpz](lists/microsoft.rpz) |

## Top Suspicious Matches

| Target | Domain | Status | Score | Baseline | Redirect | Title | Content |
|--------|--------|--------|-------|----------|----------|-------|---------|
| Coinbase | `coinhase.com` | HIGH_MATCH | 9 | `coinbase.com` | `www.hugedomains.com` | 1.00 | 1.00 |
| Coinbase | `cuinbase.com` | HIGH_MATCH | 9 | `coinbase.com` | `www.hugedomains.com` | 1.00 | 1.00 |
| Microsoft | `microsoftfonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftfonline.com` | 0.99 | 0.98 |
| Microsoft | `microsofton1ine.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsofton1ine.com` | 0.98 | 0.98 |
| Microsoft | `microsoftonlinme.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftonlinme.com` | 0.99 | 0.98 |
| Microsoft | `microsoftonllne.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftonllne.com` | 0.98 | 0.98 |
| Microsoft | `micrtosoftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `micrtosoftonline.com` | 0.99 | 0.98 |
| Microsoft | `micrusoftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `micrusoftonline.com` | 0.98 | 0.98 |
| Microsoft | `microsof5.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsof5.com` | 0.92 | 0.97 |
| Microsoft | `microsof6.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsof6.com` | 0.92 | 0.97 |
| Microsoft | `microsoft8.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoft8.com` | 0.93 | 0.97 |
| Microsoft | `microsofti.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsofti.com` | 0.95 | 0.97 |
| Microsoft | `microsoftonljne.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftonljne.com` | 0.98 | 0.97 |
| Microsoft | `microsoftorline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftorline.com` | 0.98 | 0.97 |
| Microsoft | `microsorftonline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsorftonline.com` | 0.99 | 0.97 |
| Microsoft | `micr0soft0nline.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `micr0soft0nline.com` | 0.96 | 0.96 |
| Microsoft | `micrasoft.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `micrasoft.com` | 0.92 | 0.96 |
| Microsoft | `microsgft.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsgft.com` | 0.92 | 0.96 |
| Microsoft | `microsoftw.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsoftw.com` | 0.93 | 0.96 |
| Microsoft | `microsorft.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microsorft.com` | 0.93 | 0.96 |
| Microsoft | `iicrosoft.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `iicrosoft.com` | 0.92 | 0.95 |
| Microsoft | `micr9soft.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `micr9soft.com` | 0.92 | 0.95 |
| Microsoft | `micrisoft.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `micrisoft.com` | 0.92 | 0.95 |
| Microsoft | `microasoft.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `microasoft.com` | 0.93 | 0.95 |
| Microsoft | `micrtosoft.com` | HIGH_MATCH | 6 | `microsoftonline.com` | `micrtosoft.com` | 0.93 | 0.95 |

## Operational Notes

1. Canonical redirects to the real brand are intentionally excluded from both the report rows and the blocklists
2. The blocking lists are conservative and only include `HIGH_MATCH` domains (score >= 6)
3. `MEDIUM_MATCH` findings are written to the review queue (see the Promotion Rule section) and must be reviewed manually before promoting them anywhere
4. A run that promotes nothing records an explicit `no_promotions` status in `report.json` and this README instead of silently publishing an unexplained empty feed
5. Re-run the report when you regenerate hardening lists or change target coverage
