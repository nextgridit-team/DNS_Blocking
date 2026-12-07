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

## Retiring the secret

With no workflow left referencing it, the `PAT_TOKEN` Actions secret can be
deleted from the repository settings. Doing so is a manual step outside git.
