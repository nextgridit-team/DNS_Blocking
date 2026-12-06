import socket
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import build_resolver  # noqa: E402


def fake_query(addresses, calls=None):
    def query(domain, nameservers, timeout):
        if calls is not None:
            calls.append((domain, tuple(nameservers), timeout))
        if isinstance(addresses, Exception):
            raise addresses
        return list(addresses)

    return query


def test_parse_nameservers_supports_plain_host_and_port():
    assert build_resolver.parse_nameservers("127.0.0.1:5354") == [("127.0.0.1", 5354)]
    assert build_resolver.parse_nameservers("172.30.53.53") == [("172.30.53.53", 53)]
    assert build_resolver.parse_nameservers("1.1.1.1, 8.8.8.8:53") == [
        ("1.1.1.1", 53),
        ("8.8.8.8", 53),
    ]
    assert build_resolver.parse_nameservers("[::1]:5353") == [("::1", 5353)]
    assert build_resolver.parse_nameservers("") == []


def test_parse_nameservers_rejects_invalid_entries():
    with pytest.raises(build_resolver.ResolverError):
        build_resolver.parse_nameservers("https://dns.google/dns-query")
    with pytest.raises(build_resolver.ResolverError):
        build_resolver.parse_nameservers("127.0.0.1:notaport")
    with pytest.raises(build_resolver.ResolverError):
        build_resolver.parse_nameservers("127.0.0.1:70000")


def test_describe_nameservers_round_trips_the_cli_form():
    parsed = build_resolver.parse_nameservers("127.0.0.1:5354,172.30.53.53")
    assert build_resolver.describe_nameservers(parsed) == "127.0.0.1:5354,172.30.53.53"


def test_is_sinkhole_covers_filtering_answers_only():
    for address in ("0.0.0.0", "::", "127.0.0.1", "::1"):
        assert build_resolver.is_sinkhole(address), address
    for address in ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"):
        assert not build_resolver.is_sinkhole(address), address
    assert not build_resolver.is_sinkhole("not-an-address")


def test_probe_accepts_a_resolver_that_returns_real_answers():
    result = build_resolver.probe(
        [("127.0.0.1", 5354)],
        query=fake_query(["64.233.176.100"]),
    )

    assert result.ok
    assert result.addresses == ["64.233.176.100"]
    assert result.reason == ""


def test_probe_rejects_a_resolver_that_sinkholes_the_probe_domain():
    result = build_resolver.probe(
        [("127.0.0.1", 5354)],
        query=fake_query(["0.0.0.0"]),
    )

    assert not result.ok
    assert "sinkhole" in result.reason
    assert "filtering" in result.reason


def test_probe_rejects_empty_answers_and_query_errors():
    empty = build_resolver.probe([("127.0.0.1", 5354)], query=fake_query([]))
    assert not empty.ok
    assert "no addresses" in empty.reason

    failed = build_resolver.probe(
        [("127.0.0.1", 5354)],
        query=fake_query(build_resolver.ResolverError("connection refused")),
    )
    assert not failed.ok
    assert "connection refused" in failed.reason


def test_probe_without_nameservers_fails_closed():
    result = build_resolver.probe([], query=fake_query(["64.233.176.100"]))
    assert not result.ok
    assert "no nameservers" in result.reason


def test_require_unfiltered_raises_with_the_probe_reason():
    result = build_resolver.probe([("127.0.0.1", 5354)], query=fake_query(["0.0.0.0"]))
    with pytest.raises(build_resolver.ResolverFilteringError, match="filtering"):
        build_resolver.require_unfiltered(result)


def test_nameserver_resolution_resolves_hostnames_through_the_build_resolver():
    original = socket.getaddrinfo
    query = fake_query(["93.184.216.34"])

    with build_resolver.nameserver_resolution([("127.0.0.1", 5354)], query=query):
        assert socket.getaddrinfo is not original
        entries = socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)

    assert socket.getaddrinfo is original
    assert entries == [
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443)),
    ]


def test_nameserver_resolution_caches_and_handles_ipv6():
    calls = []
    query = fake_query(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"], calls)

    with build_resolver.nameserver_resolution([("127.0.0.1", 5354)], query=query):
        first = socket.getaddrinfo("example.com", 443)
        second = socket.getaddrinfo("example.com", 443, family=socket.AF_INET6)

    assert len(calls) == 1
    assert first[0][4] == ("93.184.216.34", 443)
    assert second == [
        (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0)),
    ]


def test_nameserver_resolution_never_falls_back_to_the_system_resolver(monkeypatch):
    def system_resolver(*args, **kwargs):  # pragma: no cover - must not be called
        raise AssertionError("system resolver was consulted")

    monkeypatch.setattr(socket, "getaddrinfo", system_resolver)
    query = fake_query(build_resolver.ResolverError("timeout"))

    with build_resolver.nameserver_resolution([("127.0.0.1", 5354)], query=query):
        with pytest.raises(socket.gaierror):
            socket.getaddrinfo("example.com", 443)


def test_nameserver_resolution_delegates_literals_and_localhost():
    calls = []
    query = fake_query(["93.184.216.34"], calls)

    with build_resolver.nameserver_resolution([("127.0.0.1", 5354)], query=query):
        literal = socket.getaddrinfo("127.0.0.1", 443, type=socket.SOCK_STREAM)
        localhost = socket.getaddrinfo("localhost", 443, type=socket.SOCK_STREAM)

    assert calls == []
    assert literal[0][4] == ("127.0.0.1", 443)
    assert localhost


def test_nameserver_resolution_requires_a_nameserver():
    with pytest.raises(build_resolver.ResolverError):
        with build_resolver.nameserver_resolution([]):
            pass
