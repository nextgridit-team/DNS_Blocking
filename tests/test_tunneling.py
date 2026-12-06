"""Parsing tests for the tunneling list builder.

``scripts/tunneling.py`` ran its whole pipeline at import time, so the only way
to exercise its provider extraction or Umbrella CSV matching was to hit three
upstreams and write into the repository. It is now importable: these tests pin
the parsing rules that decide which domains land in the VPN and proxy lists.
"""

import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import tunneling  # noqa: E402


def test_get_provider_uses_the_label_before_the_tld():
    assert tunneling.get_provider("vpn.nordvpn.com") == "nordvpn"
    assert tunneling.get_provider("a.b.express-vpn.net") == "expressvpn"


def test_get_provider_handles_a_single_label():
    assert tunneling.get_provider("multihop") == "multihop"


def test_keyword_match_accepts_a_proxy_name():
    assert tunneling.domain_matches_keywords("someproxy.net", tunneling.PROXY_KEYWORDS)


def test_keyword_match_rejects_an_excluded_cloud_host():
    # Infrastructure hostnames contain "proxy" but are not providers.
    assert not tunneling.domain_matches_keywords("aws-proxy.amazonaws.com", tunneling.PROXY_KEYWORDS)
    assert not tunneling.domain_matches_keywords("gcp-proxy.example.com", tunneling.PROXY_KEYWORDS)


def test_keyword_match_rejects_an_unrelated_domain():
    assert not tunneling.domain_matches_keywords("example.com", tunneling.PROXY_KEYWORDS)


def test_parse_umbrella_csv_splits_proxy_and_vpn_matches():
    csv_text = "\n".join(
        [
            "1,nordvpn.com",
            "2,shopping.example.com",
            "3,someproxy.net",
            "4,aws-proxy.amazonaws.com",
            "5,wireguard.example.org",
            "6",
        ]
    )

    proxies, vpns = tunneling.parse_umbrella_csv(csv_text)

    assert proxies == {"someproxy.net"}
    assert vpns == {"nordvpn.com", "wireguard.example.org"}


def test_parse_umbrella_csv_normalises_case_and_whitespace():
    proxies, vpns = tunneling.parse_umbrella_csv('1, NoRdVpN.com \n2, TUNNEL.example \n')

    assert proxies == {"tunnel.example"}
    assert vpns == {"nordvpn.com"}
