# Workflow credentials

Every workflow in this directory publishes to *this* repository, so every one
of them authenticates with the automatic `GITHUB_TOKEN` (`${{ github.token }}`)
and declares the permissions it needs:

```yaml
permissions:
  contents: write   # only for workflows that commit and push
  issues: write     # only for workflows whose failure alarm opens an issue
```

Nothing here needs a personal access token. `GITHUB_TOKEN` is minted per run,
scoped by the workflow's own `permissions:` block and expires with the job;
`PAT_TOKEN` was the opposite — a long-lived secret whose expiry 403'd every
publisher at once (#2), while the workflows that had already moved to
`github.token` kept publishing.

## When a PAT would be required

A push made with `GITHUB_TOKEN` does **not** create new workflow runs. If a
workflow's push ever has to trigger another workflow (for example, publishing a
commit that must itself start `ci.yml`), that one workflow has to push with a
PAT — and only that one.

That case must be documented, not improvised:

1. Keep the reference on the line that needs it, with a trailing comment
   `# requires-pat: <why this push must trigger a workflow>`.
2. Add the workflow to the table below.

`tests/test_workflow_credentials.py` fails on any `PAT_TOKEN` reference without
that marker, so the exception cannot drift back in silently.

| Workflow | Requires PAT | Why |
| --- | --- | --- |
| _(none)_ | | No workflow chains into another; publishers run their own tests. |

## Upstream credentials

The only upstream that needs one is abuse.ch. Since **2026-10-21** their file
exports answer `410 Gone` without an `Auth-Key` header (their API answers
`401`), which is why `threatfox`, `urlhaus` and `sslbl` stopped updating (#6).
The key is free:

1. Register at <https://auth.abuse.ch/> (email + password, no payment).
2. `gh secret set ABUSE_CH_AUTH_KEY --repo nextgridit-team/DNS_Blocking` and
   paste the key. For a run outside Actions, export the same variable.
3. The generator sends it only to `*.abuse.ch` hosts, so it never leaks to the
   third-party mirrors and CDNs the build also fetches.

With no secret set the build still succeeds: those three feeds are optional
sources, so their last good published files are kept and the run log carries an
explicit warning naming the signup URL. The files do **not** silently empty.

## Where jobs run

`update.yml` (the daily publisher) and the hardening publishers run on the
self-hosted **`nexus-dnsb`** runner on the Nexus host, not on GitHub-hosted
capacity. The reason is resolution truth: that runner sends every query to its
own recursive Unbound instance (`/opt/stacks/dnsb-runner` on Nexus), so a
hostname in a feed resolves to what the internet says it is. The LAN filtering
resolver answers blocked names with `0.0.0.0`, which would make a build classify
live domains as dead.

- Runner labels: `self-hosted`, `linux`, `x64`, `dnsb`, `nexus`.
- Escape hatch: set the repo variable `UPDATE_RUNNER_LABELS` (JSON array, e.g.
  `["ubuntu-latest"]`) to move the publisher back to GitHub-hosted capacity when
  the Nexus box is down.
- PR-triggered CI stays on `ubuntu-latest`. This repository is public, so a
  self-hosted runner must never be attached to a `pull_request` /
  `pull_request_target` job — that would execute fork code on the LAN host.
- Re-registering the runner (after deleting it, or a lost state volume) needs a
  fresh registration token:
  `gh api -X POST repos/nextgridit-team/DNS_Blocking/actions/runners/registration-token`.

## Retiring the secret

With no workflow left referencing it, the `PAT_TOKEN` Actions secret can be
deleted from the repository settings. Doing so is a manual step outside git.
