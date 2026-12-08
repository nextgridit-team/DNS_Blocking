#!/usr/bin/env python3
"""Verify and use the build-side resolver for the DNS-dependent hardening jobs.

Both DNSTwist and the active-impersonation audit need to resolve names. On the
build host the default resolver is the LAN filtering resolver (and containers
inherit it through Docker's 127.0.0.11), so every domain this repo publishes
answers ``0.0.0.0`` or ``REFUSED`` there. A blocked candidate then looks dead and
the audit records it as OFFLINE.

``deploy/build-resolver`` runs a recursive unbound that never forwards to the
filtering resolver and never publishes the host's port 53. This module:

* parses a nameserver list such as ``127.0.0.1:5354`` or ``172.30.53.53``,
* probes the resolver with a domain that live blocklists always contain, and
  fails when the answer is a sinkhole address instead of a real one,
* optionally routes the process's own name resolution (``getaddrinfo``) through
  that resolver for the duration of the job.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import threading
from contextlib import ContextDecorator
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

LOGGER = logging.getLogger("build_resolver")

#: Live domain that every generic ad/tracker blocklist contains. The filtering
#: resolver answers 0.0.0.0 (or REFUSED) for it; a recursive resolver returns
#: real addresses. It is the smallest reliable "is this resolver filtering?" probe.
PROBE_DOMAIN = "doubleclick.net"

DEFAULT_TIMEOUT_SECONDS = 5.0
_SINKHOLE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("0.0.0.0/32", "::/128", "127.0.0.0/8", "::1/128")
)
_IPV4_OR_NAME_RE = re.compile(r"^[A-Za-z0-9_.*-]+$")
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")

Nameserver = Tuple[str, int]


class ResolverError(RuntimeError):
    """Base error for resolver configuration and lookup failures."""


class ResolverFilteringError(ResolverError):
    """The configured resolver is not returning real answers."""


@dataclass(frozen=True)
class ProbeResult:
    """Outcome of probing one resolver with one domain."""

    domain: str
    nameservers: Sequence[Nameserver]
    addresses: Sequence[str] = field(default_factory=tuple)
    reason: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.addresses) and not self.reason


def _parse_nameserver_entry(item: str) -> Nameserver:
    """Parse one ``host``, ``host:port`` or ``[ipv6]:port`` entry."""
    host = item
    port_text = ""

    if item.startswith("["):
        host, separator, rest = item[1:].partition("]")
        if not separator:
            raise ResolverError(f"invalid nameserver entry: {item!r}")
        if rest:
            if not rest.startswith(":"):
                raise ResolverError(f"invalid nameserver entry: {item!r}")
            port_text = rest[1:]
    elif item.count(":") == 1:
        host, _, port_text = item.partition(":")

    if not host:
        raise ResolverError(f"invalid nameserver entry: {item!r}")
    if port_text:
        if not port_text.isdigit():
            raise ResolverError(f"invalid nameserver port: {item!r}")
        port = int(port_text)
        if not 0 < port < 65536:
            raise ResolverError(f"invalid nameserver port: {item!r}")
    else:
        port = 53

    if not (_IPV4_OR_NAME_RE.match(host) or _IPV6_RE.match(host)):
        raise ResolverError(f"invalid nameserver host: {item!r}")
    return host, port


def parse_nameservers(value: Optional[str]) -> List[Nameserver]:
    """Parse ``host[:port][,host[:port]...]`` into ``(host, port)`` tuples."""
    if not value:
        return []

    parsed: List[Nameserver] = []
    for item in re.split(r"[,\s]+", value.strip()):
        if item:
            parsed.append(_parse_nameserver_entry(item))

    if not parsed:
        raise ResolverError(f"no nameservers in {value!r}")
    return parsed


def system_nameservers_from_resolv_conf(path: Optional[str] = None) -> List[Nameserver]:
    """Nameservers this process already resolves through, from ``/etc/resolv.conf``.

    Used when nothing is configured explicitly. On a GitHub-hosted runner that is
    the platform resolver; inside a container it is Docker's embedded resolver
    (``127.0.0.11``) forwarding to whatever the container was started with. Either
    way the caller still has to *prove* the result is unfiltered — a configured
    address is a claim, the probe is the evidence.
    """
    target = path or os.environ.get("BUILD_RESOLVER_RESOLV_CONF") or "/etc/resolv.conf"
    try:
        with open(target, encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        raise ResolverError(f"cannot read {target}: {exc}") from exc

    found: List[Nameserver] = []
    for line in lines:
        fields = line.split("#", 1)[0].split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            entry = _parse_nameserver_entry(fields[1])
            if entry not in found:
                found.append(entry)
    return found


def describe_nameservers(nameservers: Sequence[Nameserver]) -> str:
    """Render nameservers back into the comma-separated form the CLIs accept."""
    parts = []
    for host, port in nameservers:
        rendered = f"[{host}]" if ":" in host else host
        parts.append(rendered if port == 53 else f"{rendered}:{port}")
    return ",".join(parts)


def is_sinkhole(address: str) -> bool:
    """Return True for the addresses a filtering resolver answers with."""
    try:
        parsed = ipaddress.ip_address(address.strip())
    except ValueError:
        return False
    return any(parsed in network for network in _SINKHOLE_NETWORKS)


def query_addresses(
    domain: str,
    nameservers: Sequence[Nameserver],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> List[str]:
    """Resolve ``domain`` through ``nameservers``, returning unique A/AAAA addresses."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError as exc:  # pragma: no cover - dependency is installed by the workflows
        raise ResolverError("dnspython is required to resolve through a build resolver") from exc

    addresses: List[str] = []
    last_error: Optional[Exception] = None
    for host, port in nameservers:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [host]
        resolver.port = port
        resolver.timeout = timeout
        resolver.lifetime = timeout
        for record_type in ("A", "AAAA"):
            try:
                answer = resolver.resolve(domain, record_type, raise_on_no_answer=False)
            except dns.resolver.NXDOMAIN:
                last_error = None
                break
            except Exception as exc:  # noqa: BLE001 - reported to the caller
                last_error = exc
                continue
            if answer.rrset is None:
                continue
            for record in answer:
                address = record.address
                if address not in addresses:
                    addresses.append(address)

    if addresses:
        return addresses
    if last_error is not None:
        raise ResolverError(f"querying {describe_nameservers(nameservers)} failed: {last_error}")
    return []


def probe(
    nameservers: Sequence[Nameserver],
    domain: str = PROBE_DOMAIN,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    query: Callable[[str, Sequence[Nameserver], float], List[str]] = query_addresses,
) -> ProbeResult:
    """Probe one resolver and report whether it returns real answers."""
    if not nameservers:
        return ProbeResult(domain=domain, nameservers=nameservers, reason="no nameservers configured")

    try:
        addresses = list(query(domain, nameservers, timeout))
    except Exception as exc:  # noqa: BLE001 - any failure is a failed probe
        return ProbeResult(domain=domain, nameservers=nameservers, reason=str(exc))

    if not addresses:
        return ProbeResult(domain=domain, nameservers=nameservers, reason=f"{domain} returned no addresses")

    if all(is_sinkhole(address) for address in addresses):
        return ProbeResult(
            domain=domain,
            nameservers=nameservers,
            addresses=addresses,
            reason=(
                f"{domain} returned the sinkhole address {', '.join(addresses)} "
                f"from {describe_nameservers(nameservers)}: the resolver is filtering"
            ),
        )

    return ProbeResult(domain=domain, nameservers=nameservers, addresses=addresses)


def require_unfiltered(result: ProbeResult) -> ProbeResult:
    """Raise :class:`ResolverFilteringError` unless the probe saw real answers."""
    if result.ok:
        return result
    raise ResolverFilteringError(result.reason or "resolver probe failed")


def system_addresses(domain: str) -> List[str]:
    """Resolve ``domain`` through the process's default (configuration) resolver."""
    try:
        addrinfo = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ResolverError(f"system resolution of {domain} failed: {exc}") from exc
    addresses: List[str] = []
    for entry in addrinfo:
        address = entry[4][0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def _is_literal_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


class nameserver_resolution(ContextDecorator):
    """Route ``socket.getaddrinfo`` through a configured resolver for one scope.

    ``requests``, ``urllib3`` and ``socket.create_connection`` all resolve their
    own hostnames, so passing a nameserver to DNSTwist is not enough for the
    active-impersonation audit: the audit resolves and connects by hostname. This
    context manager resolves every non-literal hostname through the build
    resolver and hands the resulting addresses back to the caller, which keeps
    TLS SNI and the HTTP Host header on the real name.

    Failures raise :class:`socket.gaierror` instead of falling back to the
    system resolver: falling back would silently reintroduce the filtering
    resolver this exists to avoid.
    """

    def __init__(
        self,
        nameservers: Sequence[Nameserver],
        query: Callable[[str, Sequence[Nameserver], float], List[str]] = query_addresses,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self.nameservers = list(nameservers)
        self._query = query
        self._timeout = timeout
        self._original: Optional[Callable[..., list]] = None
        self._cache: Dict[str, List[str]] = {}
        self._lock = threading.Lock()

    def __enter__(self) -> "nameserver_resolution":
        if not self.nameservers:
            raise ResolverError("nameserver_resolution requires at least one nameserver")
        self._original = socket.getaddrinfo
        socket.getaddrinfo = self._getaddrinfo
        return self

    def __exit__(self, *exc_info: object) -> bool:
        if self._original is not None:
            socket.getaddrinfo = self._original
            self._original = None
        return False

    def _lookup(self, host: str) -> List[str]:
        with self._lock:
            cached = self._cache.get(host)
        if cached is not None:
            return cached

        try:
            addresses = list(self._query(host, self.nameservers, self._timeout))
        except Exception as exc:  # noqa: BLE001 - surfaced as a resolution error
            raise socket.gaierror(
                socket.EAI_NONAME,
                f"build resolver {describe_nameservers(self.nameservers)} failed for {host}: {exc}",
            ) from exc
        if not addresses:
            raise socket.gaierror(
                socket.EAI_NONAME,
                f"build resolver {describe_nameservers(self.nameservers)} returned no addresses for {host}",
            )

        with self._lock:
            self._cache[host] = addresses
        return addresses

    def _getaddrinfo(
        self,
        host: Optional[str],
        port: Optional[int],
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> list:
        if self._original is None:  # pragma: no cover - defensive
            raise ResolverError("nameserver_resolution is not installed")

        if not host or _is_literal_address(host) or host.lower() == "localhost":
            return self._original(host, port, family, type, proto, flags)

        addresses = self._lookup(host)
        socktype = type or socket.SOCK_STREAM
        entries = []
        for address in addresses:
            parsed = ipaddress.ip_address(address)
            if family not in (0, socket.AF_INET if parsed.version == 4 else socket.AF_INET6):
                continue
            if parsed.version == 4:
                sockaddr: tuple = (address, port or 0)
                entry_family = socket.AF_INET
            else:
                sockaddr = (address, port or 0, 0, 0)
                entry_family = socket.AF_INET6
            entries.append((entry_family, socktype, proto, "", sockaddr))

        if not entries:
            raise socket.gaierror(socket.EAI_NONAME, f"no usable addresses for {host}")
        return entries


def render_probe(result: ProbeResult, system: Optional[List[str]] = None) -> str:
    """Render a probe for workflow logs."""
    lines = [
        f"build resolver: {describe_nameservers(result.nameservers)}",
        f"probe domain:   {result.domain}",
    ]
    if result.addresses:
        lines.append(f"build answer:   {', '.join(result.addresses)}")
    if system is not None:
        lines.append(f"system answer:  {', '.join(system) if system else '(none)'}")
    lines.append(f"result:         {'OK' if result.ok else 'FAILED - ' + result.reason}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--nameservers",
        default=None,
        help="Comma-separated build resolver addresses (host[:port])",
    )
    parser.add_argument("--probe", default=PROBE_DOMAIN, help=f"Domain used for the probe (default: {PROBE_DOMAIN})")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS, help="Per-query timeout in seconds")
    parser.add_argument("--json", action="store_true", help="Emit a machine-readable result")
    parser.add_argument(
        "--compare-system",
        action="store_true",
        help="Also print what the process's default resolver answers for the probe",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    raw_nameservers = args.nameservers
    if raw_nameservers is None:
        raw_nameservers = os.environ.get("BUILD_RESOLVER_NAMESERVERS", "") or os.environ.get(
            "DNSTWIST_NAMESERVERS", ""
        )
    try:
        nameservers = parse_nameservers(raw_nameservers)
    except ResolverError as exc:
        LOGGER.error("%s", exc)
        return 2

    if not nameservers:
        try:
            nameservers = system_nameservers_from_resolv_conf()
        except ResolverError as exc:
            LOGGER.error("%s", exc)
            return 2
        if not nameservers:
            LOGGER.error(
                "No build resolver configured and /etc/resolv.conf lists no nameserver; "
                "set BUILD_RESOLVER_NAMESERVERS or pass --nameservers"
            )
            return 2
        LOGGER.info("no resolver configured; probing the system resolver %s", describe_nameservers(nameservers))

    result = probe(nameservers, args.probe, args.timeout)
    system: Optional[List[str]] = None
    if args.compare_system:
        try:
            system = system_addresses(args.probe)
        except ResolverError as exc:
            LOGGER.warning("%s", exc)
            system = []

    if args.json:
        print(
            json.dumps(
                {
                    "nameservers": describe_nameservers(nameservers),
                    "domain": result.domain,
                    "addresses": list(result.addresses),
                    "ok": result.ok,
                    "reason": result.reason,
                    "system_addresses": system,
                }
            )
        )
    else:
        print(render_probe(result, system))

    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
