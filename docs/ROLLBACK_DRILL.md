# Subscriber update and rollback drill

This is the release drill behind the P0 "safe subscriber update and rollback"
item in the release tracker (#64). It answers one question: **if a subscriber
installs one generation of a feed, updates to the next, and then reverts, do
they get their original answers back?**

It is a drill, not a deployment. It runs on private ports against a scratch
copy of a synthetic feed, with a stub upstream that answers every name, so no
real subscriber, resolver deployment or published list is involved.

## What the drill does

For each feed format — a hosts list (`services/recommended/home_safe.txt`) and
an RPZ zone (`rpz/recommended/security.rpz`) — it:

1. installs generation 1 into a disposable resolver and queries it;
2. updates the served file to generation 2 and queries again;
3. reverts the served file to generation 1 and queries again.

The five probes are always the same:

| probe | meaning |
| --- | --- |
| `blocked-one` | blocked by both generations |
| `blocked-two` | blocked in generation 1, released by generation 2 |
| `blocked-three` | released in generation 1, blocked by generation 2 |
| `unrelated` | never in the feed; must reach the upstream |
| `excepted` | **is** in the feed, allowed by a local operator exception |

Every name is `<probe>.rollback.example.com`, and the expected answer is derived
from the fixture bytes by `tests/test_rollback_drill.py` — the drill cannot
"pass" by recording the wrong expectation.

## Running it

```bash
scripts/rollback_drill.sh [scratch-dir]
```

Needs `dnsmasq` and `dig`; the RPZ half also needs docker with
`mvance/unbound:1.22.0`. The drill uses ports 5371 (hosts backend), 5381 (RPZ
backend) and 5390 (stub upstream), each overridable with `HOSTS_PORT`,
`RPZ_PORT` and `STUB_PORT` for a host where one of them is busy. The script
writes `results.txt` into the scratch directory and leaves nothing running.

**It refuses to record a step it cannot attribute.** Two guards, and neither is
advisory:

1. **The port must be free before the drill starts.** If anything already
   listens on a drill port, the run exits 2 and records that fact instead of a
   query row. Without this, a leftover process answers in the drill's place: a
   stray `dnsmasq` on the RPZ port produced three "steps" whose answers came
   from that process, and the script exited 0.
2. **The resolver must deny what the file it was handed blocks.** After every
   start, the drill reads the names actually present in the served file and
   queries each one; if any comes back allowed (or the file blocks nothing), the
   step is not recorded and the run exits 2. A resolver that failed to load the
   zone is not a rollback result.

`tests/test_rollback_drill.py::test_the_drill_refuses_answers_it_did_not_produce`
holds a socket open on a drill port and asserts exit 2 with no query rows.

## Recorded run

`docs/rollback-drill.json` holds the machine-readable record: fixture paths and
checksums, resolver versions, the published path each format is served from, and
every observed answer. Re-run the drill and regenerate the record when the
fixtures change; the tests fail otherwise.

`docs/rollback-drill-results.txt` is the drill's own output from that run, headed
with the command and the revision it ran in. The tests require every
`feed sha256`, `local copy sha256` and answer line in it to match the record, so
a fixture change that regenerates one and not the other fails instead of leaving
two files that disagree about what a subscriber was served.

Resolvers used: **dnsmasq 2.93** (hosts backend, `--addn-hosts` over a
Pi-hole-style local copy) and **mvance/unbound:1.22.0** (RPZ backend,
`module-config: "respip iterator"`). Stub upstream: dnsmasq answering every A
with `93.184.216.34`; the operator exception points `excepted.rollback.example.com`
at `198.51.100.7`.

### Hosts feed (`services/recommended/home_safe.txt`)

| step | served sha256 | blocked-one | blocked-two | blocked-three | unrelated | excepted |
| --- | --- | --- | --- | --- | --- | --- |
| install v1 | `afb89570…` | denied | denied | allowed | allowed | allowed |
| update v2 | `dd4b8a5c…` | denied | allowed | denied | allowed | allowed |
| revert v1 | `afb89570…` | denied | denied | allowed | allowed | allowed |

Denied means the resolver answered `0.0.0.0`; allowed means the name reached the
stub upstream and resolved to `93.184.216.34`. The `served sha256` column is the
feed file this step served — the fixture bytes, the record's `sha256` field.
dnsmasq does not read that file directly: it reads a copy with the operator's
exception line appended, which the record keeps separately as
`local_exception_copy_sha256` (`d7ac454c…` for v1, `c364f117…` for v2).

### RPZ feed (`rpz/recommended/security.rpz`)

| step | served sha256 | blocked-one | blocked-two | blocked-three | unrelated | excepted |
| --- | --- | --- | --- | --- | --- | --- |
| install v1 | `aa3a2d2a…` | `NXDOMAIN` | `NXDOMAIN` | `NOERROR` | `NOERROR` | `NOERROR 198.51.100.7` |
| update v2 | `26bb8201…` | `NXDOMAIN` | `NOERROR` | `NXDOMAIN` | `NOERROR` | `NOERROR 198.51.100.7` |
| revert v1 | `aa3a2d2a…` | `NXDOMAIN` | `NXDOMAIN` | `NOERROR` | `NOERROR` | `NOERROR 198.51.100.7` |

Verdict: in both formats the update flips exactly the two names the fixtures
change, the unrelated name keeps resolving, the operator exception survives the
update **and** the revert, and the revert restores the generation-1 checksum and
the generation-1 answers.

Re-running the committed harness from the repo root produced the same served
checksums and the same five answers in all six steps, so the record is
reproducible rather than a one-off observation.

## Findings worth keeping

- **An exception must be local.** The published feed keeps blocking
  `excepted.rollback.example.com` in both generations; only the subscriber's own
  copy (Pi-hole's whitelist/gravity edit, or Unbound's `local-zone` +
  `local-data`) allows it. Dnsmasq's `--address=` does **not** override an
  `--addn-hosts` entry, which is why the hosts half filters its own local copy
  and records that copy's checksum separately.
- **RPZ needs the respip module, and the failure is quiet.** `unbound-checkconf`
  validates a config without `respip` and exits 0; the daemon then refuses to
  start with `fatal error: RPZ requires the respip module` and exits 1. Under
  the default logging that line goes to syslog, so the visible symptom is a
  resolver that answers nothing rather than a config error. Measured on
  `mvance/unbound:1.22.0`: checkconf `no errors`, daemon exit 1, and the message
  only captured after pinning `logfile:`. The drill config pins
  `module-config: "respip iterator"`, and the drill verifies the load rather than
  trusting it: every name the served zone blocks must answer `NXDOMAIN` (or
  `0.0.0.0`) before the step is written down.
- **`.invalid` is not neutral.** Unbound carries an RFC 6761 `local-zone` for
  `invalid.`, so a blocked name and a never-mentioned `.invalid` name both come
  back `NXDOMAIN` from the local resolver and cannot be told apart. The fixtures
  therefore use `*.rollback.example.com` under a stub upstream.

## Scope

Recording a rollback is a subscriber-side operation: pin the previous file (or
the previous commit's raw URL) and reload the resolver. Nothing in this drill
changes a published URL, a subscriber configuration or the build.
