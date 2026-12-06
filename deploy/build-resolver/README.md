# Build-side resolver

The hardening jobs (`update_twisted.yml`, `update_active_impersonation.yml`)
must resolve names that this repository publishes as blocked. The build host's
resolver is the LAN filtering resolver, and Docker hands that resolver to every
container through `127.0.0.11`, so on the build host:

```console
$ dig +short doubleclick.net @127.0.0.53
0.0.0.0
$ dig +short doubleclick.net @127.0.0.1 -p 5354
64.233.176.100
64.233.176.101
...
```

Through the filtering resolver a blocked candidate answers `0.0.0.0` or
`REFUSED`, which DNSTwist reports as unregistered and the active-impersonation
audit records as OFFLINE. This stack gives those jobs a resolver that is not
filtering.

## What it runs

`compose.yaml` starts one `mvance/unbound` container:

- recursion from the root servers, no `forward-zone`, so no upstream resolver
  (including the host's) can rewrite an answer;
- `access-control` limited to loopback and the `172.30.53.0/24` build network,
  everything else refused;
- published only on `127.0.0.1:5354`, never on the host's `:53`, which belongs to
  the filtering resolver;
- a stable container address, `172.30.53.53`, for containers on the stack
  network.

## Start it

```bash
cd deploy/build-resolver
docker compose up -d
docker compose ps
```

`scripts/build_resolver.py` needs `dnspython` (`pip install dnspython`); the
workflows install it into their own virtualenv.

Verify the resolver is not filtering before the jobs run:

```bash
python3 scripts/build_resolver.py --nameservers 127.0.0.1:5354 --compare-system
```

Exit status is `0` only when the probe domain returns a real address. A
sinkhole (`0.0.0.0`, `::`, `127.0.0.1`) or a query error fails with the reason.

Probe the same blocked domain through both resolvers from the build host:

```bash
dig +short doubleclick.net @127.0.0.53      # 0.0.0.0 (filtering resolver)
dig +short doubleclick.net @127.0.0.1 -p 5354  # real addresses (build resolver)
```

## Point the jobs at it

- A runner installed directly on the build host: set the repository variable
  `DNSTWIST_NAMESERVERS=127.0.0.1:5354` (and optionally
  `ACTIVE_IMPERSONATION_NAMESERVERS`). Both workflows default to that address.
- A runner running as a container: attach it to the stack network and give it
  the resolver as its DNS server:

  ```yaml
  services:
    runner:
      networks:
        - dnsb-build-dns
      dns:
        - 172.30.53.53
  ```

  Then set `DNSTWIST_NAMESERVERS=172.30.53.53`.

Both workflows run `scripts/build_resolver.py` before generating anything, and
`generate_twisted.py` / `generate_active_impersonation.py` repeat the same check
at startup, so a job pointed at a filtering resolver fails instead of publishing
lists with blocked candidates silently removed.

## Stop it

```bash
cd deploy/build-resolver
docker compose down
```

The named network `dnsb-build-dns` is created by the stack; `down` removes it.
