"""A published list holds domains, and the entry count says how many.

The upstream tunneling lists open with category and timestamp headers
(`# Type: proxy_list`, `# Updated 2026-12-14T00:21:36Z`). `fetch_list()` kept every
non-empty line, so a header became a "domain": `get_provider()` minted a provider out of
it (`typeproxylist`), the README advertised that header-only file as a list of one entry,
and the aggregates shipped the comment lines to subscribers.

Two properties are checked, on synthetic fixtures and on the tree that ships:

* upstream text is parsed into domains only, and a per-provider file that this run did not
  write is removed instead of accumulating (209 dated snapshots had built up);
* nothing under `tunneling/` ships a comment line, and no published list is header-only.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))


class FakeResponse:
    def __init__(self, text: str) -> None:
        self.text = text

    def raise_for_status(self) -> None:
        return None


@pytest.fixture()
def tunneling(monkeypatch, tmp_path):
    """Import the generator with its three module-level directories pointed at tmp."""
    import tunneling as module  # noqa: PLC0415

    root = tmp_path / "tunneling"
    proxy = root / "proxy"
    vpn = root / "vpn"
    for path in (root, proxy, vpn):
        path.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(module, "TUNNELING_DIR", root)
    monkeypatch.setattr(module, "PROXY_DIR", proxy)
    monkeypatch.setattr(module, "VPN_DIR", vpn)
    monkeypatch.chdir(tmp_path)
    return module


def test_upstream_headers_never_become_domains(tunneling, monkeypatch):
    body = (
        "# Proxies, web-based, in general\n"
        "# Type: proxy_list\n"
        "\n"
        "alpha.example.com\n"
        "  beta.example.net  \n"
        "# Updated 2026-12-14T00:21:36Z\n"
        "gamma.example.org\n"
    )
    monkeypatch.setattr(tunneling.requests, "get", lambda *a, **k: FakeResponse(body))

    assert tunneling.fetch_list("https://example.invalid/list.txt") == [
        "alpha.example.com",
        "beta.example.net",
        "gamma.example.org",
    ]


def test_per_provider_files_hold_domains_and_header_only_ones_are_removed(tunneling):
    vpn = tunneling.VPN_DIR
    # A stale dated snapshot from a previous deploy, and a header that became a provider.
    (vpn / "vpn_updated20261213t002044z.txt").write_text("# Updated 2026-12-13T00:20:44Z\n")
    (vpn / "vpn_typeproxylist.txt").write_text("# Type: proxy_list\n")
    # A list whose provider is absent from this run but whose bytes are still domains:
    # retiring it is a subscriber-visible decision, not a side effect of a build.
    retired_candidate = vpn / "vpn_vanished.txt"
    retired_candidate.write_text("gone.example.com\n")
    keep = vpn / "README.md"
    keep.write_text("not a list\n")

    tunneling.write_per_provider({"a.example.com", "b.example.com"}, "vpn", vpn)

    written = sorted(p.name for p in vpn.glob("vpn_*.txt"))
    assert written == ["vpn_example.txt", "vpn_vanished.txt"], written
    assert (vpn / "vpn_example.txt").read_text() == "a.example.com\nb.example.com\n"
    assert not (vpn / "vpn_updated20261213t002044z.txt").exists()
    assert not (vpn / "vpn_typeproxylist.txt").exists()
    assert retired_candidate.exists(), "a list that still holds domains must be left alone"
    assert keep.exists(), "pruning must not touch anything that is not a per-provider list"


def test_the_advertised_entry_count_counts_domains_not_headers(tunneling):
    (tunneling.VPN_DIR / "vpn_three.txt").write_text(
        "# Updated 2026-12-14T00:21:36Z\na.example.com\nb.example.com\nc.example.com\n"
    )
    (tunneling.VPN_DIR / "vpn_header_only.txt").write_text("# Type: proxy_web\n")

    section = tunneling.build_readme_section("2026-01-01 00:00 UTC")

    assert "| vpn_three | 3 |" in section, section
    assert "| vpn_header_only | 0 |" in section, section


def test_no_published_tunneling_list_is_header_only():
    ships = sorted(p for p in (REPO_ROOT / "tunneling").rglob("*.txt"))
    assert ships, "no tunneling lists found — the tree changed shape"
    header_only = [
        str(p.relative_to(REPO_ROOT))
        for p in ships
        if not any(
            line.strip() and not line.lstrip().startswith("#")
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()
        )
    ]
    assert not header_only, f"{len(header_only)} published lists hold only a header, e.g. {header_only[:3]}"


def test_no_published_tunneling_list_ships_comment_lines():
    ships = sorted(p for p in (REPO_ROOT / "tunneling").rglob("*.txt"))
    offenders = []
    for path in ships:
        for number, line in enumerate(
            path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1
        ):
            if line.lstrip().startswith("#"):
                offenders.append(f"{path.relative_to(REPO_ROOT)}:{number}: {line.strip()[:40]}")
    assert not offenders, f"{len(offenders)} comment lines ship in published lists, e.g. {offenders[:3]}"
