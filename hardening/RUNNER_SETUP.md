# Hardening Runner Setup

These workflows now default to a **self-hosted Linux GitHub Actions runner**
because they must reach a build-side resolver that is not the LAN filtering
resolver. They use the runner's installed `python3` instead of
`actions/setup-python`, which avoids platform-compatibility issues on
self-hosted systems. On Debian 13 and similar systems, the workflows create
their own virtual environments so they do not try to install packages into the
system Python.

**Do not point these jobs at the LAN resolver.** The build host's
`/etc/resolv.conf` points at the filtering resolver these lists feed, and Docker
hands that resolver to every container through `127.0.0.11`. A blocked candidate
answers `0.0.0.0` (or `REFUSED`) there, so DNSTwist reports it as unregistered
and the active-impersonation audit records it as OFFLINE.

## Recommended Topology

- Run `deploy/build-resolver` on the build host: a recursive unbound that is
  reachable only on the host loopback at `127.0.0.1:5354` (never the host's
  port 53) and forwards to no one.
- Host the runner on the build host, or in a container attached to the stack
  network with `dns: 172.30.53.53`.
- Let the runner keep the default GitHub labels such as `self-hosted` and `linux`.

## Repo Configuration

Set these GitHub repository variables:

- `HARDENING_RUNNER_LABELS`
  Optional override if you want a stricter runner match than the default
  `["self-hosted","linux"]`
  Example:
  `["self-hosted","linux","x64"]`
- `ACTIVE_IMPERSONATION_RUNNER_LABELS`
  Optional override for the separate review workflow. If unset, it falls back to
  `HARDENING_RUNNER_LABELS`, then to `["self-hosted","linux"]`.
  Example:
  `["self-hosted","linux","x64"]`
- `ACTIVE_IMPERSONATION_MAX_WORKERS`
  Optional concurrent probe count for the separate review workflow.
  The workflow now defaults to:
  `10`
  Example:
  `10`
- `ACTIVE_IMPERSONATION_TARGET_JOBS`
  Optional number of targets to audit in parallel in the separate review workflow.
  The workflow now defaults to:
  `2`
  Example:
  `3`
- `ACTIVE_IMPERSONATION_CONNECT_TIMEOUT`
  Optional socket connect timeout in seconds for the separate review workflow.
  Example:
  `5`
- `ACTIVE_IMPERSONATION_READ_TIMEOUT`
  Optional HTTP read timeout in seconds for the separate review workflow.
  Example:
  `10`
- `ACTIVE_IMPERSONATION_MAX_RESPONSE_BYTES`
  Optional response-byte cap per probe for the separate review workflow.
  Example:
  `262144`
- `DNSTWIST_NAMESERVERS`
  The build resolver the DNSTwist job queries. The workflow defaults to
  `127.0.0.1:5354`, which `deploy/build-resolver` publishes on the host loopback.
  Example:
  `127.0.0.1:5354`
- `ACTIVE_IMPERSONATION_NAMESERVERS`
  Optional override for the active-impersonation audit. If unset it falls back to
  `DNSTWIST_NAMESERVERS`, then to `127.0.0.1:5354`. Every lookup and connection in
  that job is routed through this resolver.
  Example:
  `127.0.0.1:5354`
- `DNSTWIST_JOBS`
  Optional concurrent seed-job count. The workflow now defaults to:
  `3`
- `DNSTWIST_THREADS`
  The workflow now defaults to:
  `12`
  Override if you want something else.
  Example:
  `16`
- `ACTIVE_IMPERSONATION_TARGETS`
  Optional comma-separated subset for the separate active review workflow.
  Example:
  `paypal,okta,microsoft`
- `ACTIVE_IMPERSONATION_MAX_CANDIDATES`
  Optional per-target cap for the separate active review workflow so it does not
  probe every generated domain in one run.
  Example:
  `25`

If you leave `HARDENING_RUNNER_LABELS` unset, the workflow at
`.github/workflows/update_twisted.yml` will target any runner with the default
`self-hosted` and `linux` labels.

If you leave `ACTIVE_IMPERSONATION_RUNNER_LABELS` unset, the workflow at
`.github/workflows/update_active_impersonation.yml` will reuse the same runner
selection.

## Minimum Runner Checklist

Inside the container:

1. Install Python 3.11+
2. Install `python3-venv` and `python3-pip`
3. Install the GitHub Actions runner
4. Register it with this repo
5. Confirm the runner shows the default `self-hosted` and `linux` labels
6. Confirm `deploy/build-resolver` answers on `127.0.0.1:5354` (see its README)
7. Confirm `python3 -m pip` and `python3 -m venv` work on the runner host
8. Tune `DNSTWIST_JOBS` and `DNSTWIST_THREADS` together instead of cranking only one knob
9. If you leave the variables unset, the workflow will run with `DNSTWIST_JOBS=3` and `DNSTWIST_THREADS=12`
10. Decide whether the separate active review workflow should share this runner or use its own labels

On Debian 13, this is usually enough:

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git curl ca-certificates
```

## Quick Validation

From the runner host, this should work:

```bash
python3 -m venv .venv-hardening
. .venv-hardening/bin/activate
python -m pip install --upgrade pip
python -m pip install dnstwist dnspython requests
DNSTWIST_NAMESERVERS=127.0.0.1:5354 python scripts/build_resolver.py --compare-system
DNSTWIST_NAMESERVERS=127.0.0.1:5354 DNSTWIST_JOBS=3 DNSTWIST_THREADS=12 python scripts/generate_twisted.py --target paypal
```

If that succeeds, the scheduled hardening workflow should work too.

If you want to validate the active impersonation stage too, try a small scoped run:

```bash
ACTIVE_IMPERSONATION_MAX_CANDIDATES=10 python scripts/generate_active_impersonation.py --target paypal
```

That stage only publishes `HIGH_MATCH` findings (`score >= 6`) to the blocklists; `MEDIUM_MATCH`
findings go to `hardening/active_impersonation/review_queue/` for analyst review. If a run promotes
nothing it records `promotion.status: no_promotions` in `report.json` and says so in the README and
in the blocklist headers.

To re-render the report artifacts from an already committed `report.json` without probing upstreams:

```bash
python scripts/generate_active_impersonation.py --reuse-report hardening/active_impersonation/report.json
```
