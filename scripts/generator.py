#!/usr/bin/env python3
"""
Threat Intelligence Blocklist Generator

Generates three output tiers from the same source data:
1. Standard service blocklists
   - services/categories/<group>.txt
   - services/lists/<group>/<source>.txt
   - services/README.md

2. Security exact-host blocklists
   - security/categories/<group>.txt
   - security/lists/<group>/<source>.txt
   - security/README.md

3. Unbound RPZ policies
   - rpz/categories/<group>.rpz
   - rpz/lists/<group>/<source>.rpz
   - rpz/README.md
"""

import requests
import re
import csv
import gzip
import json
import os
import subprocess
import tarfile
import logging
from functools import lru_cache
from io import StringIO, BytesIO
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone
from typing import Set, Dict, Iterable, List, Optional, Tuple, cast
from urllib.parse import quote, unquote, urlparse, urlsplit, urlunsplit

# -----------------------------
# Configuration
# -----------------------------
REQUEST_TIMEOUT = 60
MAX_FILE_SIZE_MB = 90  # Safety buffer under GitHub 100MB limit
MAX_RETRIES = 3
RETRY_DELAY = 2

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
CUSTOM_DOMAINS_FILES = [
    SCRIPT_DIR / "custom_domains.json",
    REPO_ROOT / "custom_domains.json",
]
SOURCE_POLICIES_FILE = SCRIPT_DIR / "source_policies.json"

REPO = "nextgridit-team/DNS_Blocking"
BRANCH = "main"

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

#: Secret values known to this run. Anything that writes a URL or an error text
#: to a log, a report or a published header passes it through `redact_secrets`
#: first: abuse.ch embeds its Auth-Key in the export URL path, and request
#: exceptions quote the full URL.
_SECRET_VALUES: Set[str] = set()
REDACTED = "REDACTED"


def register_secret(value: Optional[str]) -> None:
    """Remember a secret so every later log line and report redacts it.

    Request exceptions quote the URL they failed on, so a key embedded in a
    URL path arrives percent-encoded and a plain substring replace misses it.
    Register the percent-encoded (and decoded) forms too.
    """
    if value and len(value) >= 8:
        _SECRET_VALUES.add(value)
        encoded = quote(value)
        if encoded != value:
            _SECRET_VALUES.add(encoded)
        decoded = unquote(value)
        if decoded != value:
            _SECRET_VALUES.add(decoded)


#: URLhaus embeds the Auth-Key in its export path; whatever redaction misses
#: (an unregistered key, a re-encoded form), the path segment is structurally
#: rewritten so the canonical recorded URL never carries it. The key segment
#: may itself contain slashes (an operator can paste a whole command), so the
#: segment match is non-greedy up to the closing ``/recent.csv``.
_URLHAUS_EXPORT_PATH_RE = re.compile(
    r"(urlhaus-api\.abuse\.ch/v2/files/exports/)(.+?)(/recent\.csv)"
)


def scrub_urlhaus_export_path(text):
    """Return ``text`` with the URLhaus export Auth-Key segment redacted."""
    if not isinstance(text, str):
        return text
    return _URLHAUS_EXPORT_PATH_RE.sub(r"\1" + REDACTED + r"\3", text)


def redact_secrets(text):
    """Return ``text`` with every registered secret replaced by ``REDACTED``."""
    if not isinstance(text, str) or not _SECRET_VALUES:
        return scrub_urlhaus_export_path(text)
    for secret in _SECRET_VALUES:
        text = text.replace(secret, REDACTED)
    return scrub_urlhaus_export_path(text)


class _RedactSecretsFilter(logging.Filter):
    """Redact registered secrets from every record a handler emits."""

    def filter(self, record: logging.LogRecord) -> bool:
        if _SECRET_VALUES:
            message = record.getMessage()
            redacted = redact_secrets(message)
            if redacted != message:
                record.msg = redacted
                record.args = ()
        return True


for _handler in logging.getLogger().handlers:
    _handler.addFilter(_RedactSecretsFilter())


def get_abusech_auth_key() -> Optional[str]:
    """Return the abuse.ch Auth-Key from the environment, registered for redaction."""
    key = os.environ.get(ABUSECH_AUTH_KEY_ENV, "").strip()
    if not key:
        return None
    register_secret(key)
    return key

SECURITY_OUTPUT_GROUPS = {
    "badware_hoster",
    "dynamic_dns",
    "malware",
    "phishing",
    "scam",
}

OUTPUT_CATEGORY_META = {
    "abuse": {"emoji": "🚨", "label": "Abuse & Malvertising"},
    "adult": {"emoji": "🔞", "label": "Adult Content"},
    "ai": {"emoji": "🤖", "label": "AI Assistants"},
    "crypto": {"emoji": "🪙", "label": "Crypto & Cryptojacking"},
    "badware_hoster": {"emoji": "🗄️", "label": "Badware Hosters"},
    "cdn": {"emoji": "☁️", "label": "CDNs & Edge"},
    "dating": {"emoji": "💕", "label": "Dating Services"},
    "dns": {"emoji": "🛜", "label": "DNS Providers"},
    "dns_bypass": {"emoji": "🛡️", "label": "DNS / VPN Bypass"},
    "drugs": {"emoji": "💊", "label": "Drugs"},
    "dynamic_dns": {"emoji": "🌐", "label": "Dynamic DNS"},
    "gambling": {"emoji": "🎰", "label": "Gambling & Betting"},
    "gaming": {"emoji": "🎮", "label": "Gaming Platforms"},
    "hosting": {"emoji": "🗃️", "label": "Hosting & File Platforms"},
    "malware": {"emoji": "🦠", "label": "Malware & Threats"},
    "messenger": {"emoji": "💬", "label": "Messaging Apps"},
    "phishing": {"emoji": "🎣", "label": "Phishing & Scam Sites"},
    "piracy": {"emoji": "🏴‍☠️", "label": "Piracy"},
    "privacy": {"emoji": "🕶️", "label": "Privacy Tools"},
    "redirect": {"emoji": "↪️", "label": "Redirectors"},
    "scam": {"emoji": "💸", "label": "Scam & Fraud"},
    "shopping": {"emoji": "🛍️", "label": "Shopping & Marketplaces"},
    "social_network": {"emoji": "📱", "label": "Social Networks"},
    "smart_tv": {"emoji": "📡", "label": "Smart TV Telemetry"},
    "software": {"emoji": "🧰", "label": "Software & Updates"},
    "streaming": {"emoji": "📺", "label": "Streaming Services"},
    "torrent": {"emoji": "🧲", "label": "Torrent"},
    "tracking": {"emoji": "🛰️", "label": "Tracking & Analytics"},
    "url_shortener": {"emoji": "🔗", "label": "URL Shorteners"},
    "vaping": {"emoji": "💨", "label": "Vaping"},
}

OUTPUT_PROFILES = {
    "services": {
        "base_dir": Path("services"),
        "lists_dir": Path("services/lists"),
        "categories_dir": Path("services/categories"),
        "recommended_dir": Path("services/recommended"),
        "readme_path": Path("services/README.md"),
        "quality_report_path": Path("services/quality_report.json"),
        "file_extension": ".txt",
        "format": "hosts",
        "title": "Threat Intelligence & Content Blocklists",
        "summary": (
            "Home-safe default layer for Pi-hole, AdGuard Home, and similar DNS blockers. "
            "Lists stay registrable-domain based by default so they are easier to reason about "
            "and less likely to overblock."
        ),
        "audience": "Home-safe / standard",
        "risk": "Moderate",
        "include_groups": None,
        "force_exact_groups": set(),
        "quick_start_title": "Quick Start (Recommended)",
        "quick_start_body": (
            "Use the aggregated category lists below if you want broad blocking with lower churn "
            "and easier troubleshooting."
        ),
        "category_intro": "One-click blocklists combining multiple sources for everyday blocking.",
        "advanced_intro": (
            "For granular control, each source is available separately if you want source-level "
            "attribution or need to disable one feed."
        ),
        "recommended_bundles": [
            {
                "bundle_id": "home_safe",
                "name": "Home Safe",
                "best_for": "Most home users",
                "description": "Balanced default with common security, abuse, and tracking coverage.",
                "groups": [
                    "abuse",
                    "badware_hoster",
                    "dynamic_dns",
                    "malware",
                    "phishing",
                    "redirect",
                    "scam",
                    "tracking",
                ],
                "preserve_subdomains": False,
            },
            {
                "bundle_id": "family",
                "name": "Family",
                "best_for": "Shared devices and kid-safe networks",
                "description": "Home Safe plus adult, dating, gambling, drugs, and vaping blocks.",
                "groups": [
                    "abuse",
                    "adult",
                    "badware_hoster",
                    "dating",
                    "drugs",
                    "dynamic_dns",
                    "gambling",
                    "malware",
                    "phishing",
                    "redirect",
                    "scam",
                    "tracking",
                    "vaping",
                ],
                "preserve_subdomains": False,
            },
            {
                "bundle_id": "aggressive",
                "name": "Aggressive",
                "best_for": "Lock-it-down blocking",
                "description": "Family profile plus crypto, piracy, and torrent-heavy domains.",
                "groups": [
                    "abuse",
                    "adult",
                    "badware_hoster",
                    "crypto",
                    "dating",
                    "drugs",
                    "dynamic_dns",
                    "gambling",
                    "malware",
                    "phishing",
                    "piracy",
                    "redirect",
                    "scam",
                    "torrent",
                    "tracking",
                    "vaping",
                ],
                "preserve_subdomains": False,
            },
        ],
        "usage": [
            "### Pi-hole",
            "1. Navigate to **Settings** → **Lists** (v6; v5 calls this **Group Management** → **Adlists**)",
            "2. Paste the **Raw URL** of your desired list and set the type to **Blocking**",
            "3. Click **Save**",
            "4. Run **Tools** → **Update Gravity** (or `pihole -g`) and check the domain count",
            "",
            "### AdGuard Home",
            "1. Go to **Filters** → **DNS blocklists**",
            "2. Click **Add blocklist** → **Add a custom list**",
            "3. Paste the **Raw URL** and provide a name",
            "4. Click **Save**",
        ],
        "format_notes": [
            "**Hosts file format** - `0.0.0.0 hostname` for broad compatibility",
            "**Registrable domains by default** - avoids invalid suffixes like `co.uk`",
            "**Exact hostnames preserved where needed** - mainly DNS endpoint overrides",
            "**One entry per line** with commented headers and generation metadata",
        ],
    },
    "security": {
        "base_dir": Path("security"),
        "lists_dir": Path("security/lists"),
        "categories_dir": Path("security/categories"),
        "recommended_dir": Path("security/recommended"),
        "readme_path": Path("security/README.md"),
        "quality_report_path": Path("security/quality_report.json"),
        "file_extension": ".txt",
        "format": "hosts",
        "title": "Exact-Host Security Blocklists",
        "summary": (
            "Security-focused host blocking for phishing, malware, scam, dynamic DNS, and "
            "badware hoster feeds. These lists preserve exact hostnames so URL-derived feeds "
            "stay precise instead of collapsing to broad registrable roots."
        ),
        "audience": "Security-focused / higher churn",
        "risk": "Elevated",
        "include_groups": SECURITY_OUTPUT_GROUPS,
        "force_exact_groups": SECURITY_OUTPUT_GROUPS,
        "quick_start_title": "Quick Start",
        "quick_start_body": (
            "Use these lists when you want stronger protection against exact phishing or malware "
            "hosts and you are comfortable with faster list churn."
        ),
        "category_intro": (
            "Exact-host category bundles built from higher-sensitivity security feeds."
        ),
        "advanced_intro": (
            "Each source is also available separately if you want tighter source attribution or "
            "to tune false-positive handling."
        ),
        "recommended_bundles": [
            {
                "bundle_id": "security",
                "name": "Security",
                "best_for": "People who want stronger phishing and malware coverage",
                "description": "Exact-host security coverage across phishing, malware, scams, dynamic DNS, and badware hosters.",
                "groups": sorted(SECURITY_OUTPUT_GROUPS),
                "preserve_subdomains": True,
            },
        ],
        "usage": [
            "### Pi-hole / AdGuard Home",
            "1. Import the **Raw URL** of the exact-host list you want",
            "2. Start with the aggregated categories before stacking individual feeds",
            "3. Watch query logs closely after enabling them",
            "",
            "### When to use this layer",
            "1. You want stronger phishing and malware coverage",
            "2. You are comfortable whitelisting exact hosts when needed",
            "3. You prefer precision over broad domain collapsing",
        ],
        "format_notes": [
            "**Hosts file format** - `0.0.0.0 hostname`",
            "**Exact hostnames preserved** - designed for URL-derived security feeds",
            "**Higher churn** - entries can appear and disappear faster than the standard layer",
            "**Best paired with logging and allowlisting** when you run it broadly",
        ],
    },
    "rpz": {
        "base_dir": Path("rpz"),
        "lists_dir": Path("rpz/lists"),
        "categories_dir": Path("rpz/categories"),
        "recommended_dir": Path("rpz/recommended"),
        "readme_path": Path("rpz/README.md"),
        "quality_report_path": Path("rpz/quality_report.json"),
        "file_extension": ".rpz",
        "format": "rpz",
        "title": "RPZ Security Policies",
        "summary": (
            "Unbound-friendly RPZ zone files generated from the same exact-host security layer. "
            "This is the advanced output for users who want native response-policy feeds instead "
            "of hosts-style blocklists."
        ),
        "audience": "Advanced / Unbound RPZ",
        "risk": "Elevated",
        "include_groups": SECURITY_OUTPUT_GROUPS,
        "force_exact_groups": SECURITY_OUTPUT_GROUPS,
        "quick_start_title": "Quick Start",
        "quick_start_body": (
            "Use these files when you run Unbound or another resolver that supports RPZ and you "
            "want policy-zone blocking instead of hosts-style imports."
        ),
        "category_intro": "RPZ category bundles for exact-host security blocking.",
        "advanced_intro": (
            "Per-source RPZ files are available if you want to map individual feeds into separate "
            "policy zones."
        ),
        "recommended_bundles": [
            {
                "bundle_id": "security",
                "name": "Security RPZ",
                "best_for": "Unbound and RPZ-capable resolvers",
                "description": "Resolver-native exact-host policy zone covering phishing, malware, scams, dynamic DNS, and badware hosters.",
                "groups": sorted(SECURITY_OUTPUT_GROUPS),
                "preserve_subdomains": True,
            },
        ],
        "usage": [
            "### Unbound",
            "1. Place the `.rpz` file somewhere your resolver can read it",
            "2. Load the `respip` module and put it first: `module-config: \"respip validator iterator\"`",
            "3. Point an `rpz:` clause at the file and restart Unbound",
            "",
            "Both details are required. An `rpz:` clause without `respip` in `module-config` is a "
            "startup failure (`fatal error: RPZ requires the respip module`), and handing Unbound a "
            "hosts list as a `zonefile` ends in `fatal error: auth_zones could not be setup` - "
            "these files are zones.",
            "",
            "### Why use RPZ here",
            "1. Keeps exact-host security feeds in a resolver-native format",
            "2. Makes feed separation easier than large monolithic includes",
            "3. Fits well with local automation and scheduled updates",
        ],
        "format_notes": [
            "**RPZ zone format** with `CNAME .` policy actions",
            "**Exact hostnames preserved** for URL-derived threat feeds",
            "**Advanced output** intended for Unbound or other RPZ-capable resolvers",
            "**Recommended after testing the matching `security/` hosts lists first**",
            "**Your zone name counts against the 255-byte DNS name limit**: owner names "
            "are stored relative to the `rpz:` name you choose, so the documented "
            "`dnsb-security.rpz` (19 wire bytes) leaves room for owners up to 237 bytes. "
            "Longer owners are omitted and the file header says so "
            "(`; Dropped: N name(s) ...`). If you rename the zone, the budget shrinks by "
            "the extra length: keep owner plus zone name at or under 255 bytes, or "
            "Unbound refuses the whole file with `Domainname length overflow`.",
        ],
    },
}

# Backwards-compatible aliases for the default services output.
BASE_DIR = OUTPUT_PROFILES["services"]["base_dir"]
LISTS_DIR = OUTPUT_PROFILES["services"]["lists_dir"]
CATEGORIES_DIR = OUTPUT_PROFILES["services"]["categories_dir"]
README_PATH = OUTPUT_PROFILES["services"]["readme_path"]

# -----------------------------
# Feed URLs
# -----------------------------
ADGUARD_URL = "https://adguardteam.github.io/HostlistsRegistry/assets/services.json"
PHISHING_ARMY_BASE = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database"
    "/refs/heads/master/phishing-domains-ACTIVE"
)
PHISHING_ARMY_URLS = [
    f"{PHISHING_ARMY_BASE}/phishing-domains-ACTIVE1.adblock",
    f"{PHISHING_ARMY_BASE}/phishing-domains-ACTIVE2.adblock",
]
# abuse.ch has required a free Auth-Key since 2026-10-21; the legacy anonymous
# exports answer 410. The key comes from this environment variable and never
# from the repository. Without it both feeds are recorded as unavailable and keep
# their last published output (both are `required: false`).
ABUSECH_AUTH_KEY_ENV = "ABUSECH_AUTH_KEY"
# ThreatFox: the documented query API, which takes the key as an `Auth-Key`
# header rather than in the URL. `days` is capped at 7 by the API; the legacy
# "recent" export it replaces covered less than that.
THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"
THREATFOX_API_DAYS = 7
THREATFOX_MIN_CONFIDENCE = 50
# URLhaus: the authenticated bulk export. abuse.ch puts the key in the URL path,
# so this URL is a secret until `redact_secrets` has run over it.
URLHAUS_EXPORT_URL_TEMPLATE = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
OPENPHISH_URL = "https://openphish.com/feed.txt"
SSLBL_URL = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"
PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.json"
PHISHTANK_GZ_URL = "https://data.phishtank.com/data/online-valid.json.gz"
PHISHTANK_USER_AGENT = "phishtank/sparksbenjamin-dns-blocking"
EMERGING_THREATS_URL = "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt"
UKLANS_CACHE_DOMAINS_URL = "https://raw.githubusercontent.com/uklans/cache-domains/master/cache_domains.json"
UKLANS_RAW_BASE_URL = "https://raw.githubusercontent.com/uklans/cache-domains/master/"
PUBLIC_SUFFIX_LIST_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
BLOCKLISTPROJECT_SCAM_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/scam.txt"
BLOCKLISTPROJECT_FRAUD_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/fraud.txt"
BLOCKLISTPROJECT_RANSOMWARE_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/ransomware.txt"
BLOCKLISTPROJECT_TRACKING_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/tracking.txt"
BLOCKLISTPROJECT_ABUSE_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/abuse.txt"
BLOCKLISTPROJECT_CRYPTO_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/crypto.txt"
BLOCKLISTPROJECT_DRUGS_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/drugs.txt"
BLOCKLISTPROJECT_PIRACY_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/piracy.txt"
BLOCKLISTPROJECT_REDIRECT_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/redirect.txt"
BLOCKLISTPROJECT_SMART_TV_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/smart-tv.txt"
BLOCKLISTPROJECT_TORRENT_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/torrent.txt"
BLOCKLISTPROJECT_VAPING_URL = "https://raw.githubusercontent.com/blocklistproject/Lists/master/vaping.txt"
HAGEZI_DYNDNS_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/dyndns-onlydomains.txt"
HAGEZI_HOSTER_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/hoster-onlydomains.txt"
HAGEZI_FAKE_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt"
HAGEZI_DOH_VPN_PROXY_BYPASS_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt"
HAGEZI_URLSHORTENER_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/urlshortener-onlydomains.txt"
SHADOWWHISPERER_DATING_URL = "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/RAW/Dating"

# Adult lists (selective to avoid insane sizes)
STEVENBLACK_PORN_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts"
CHADMAYFIELD_PORN_URL = "https://raw.githubusercontent.com/chadmayfield/my-pihole-blocklists/master/lists/pi_blocklist_porn_top1m.list"
UT1_ADULT_URL = "https://dsi.ut-capitole.fr/blacklists/download/adult.tar.gz"

UKLANS_SKIP_SERVICES = {"test", "wsus"}
COMMON_SECOND_LEVEL_REGISTRIES = {
    "ac",
    "co",
    "com",
    "edu",
    "gen",
    "go",
    "gov",
    "id",
    "lg",
    "mil",
    "ne",
    "net",
    "nom",
    "or",
    "org",
    "sch",
}
UKLANS_SERVICE_OVERRIDES = {
    "arenanet": {"service_id": "arenanet", "name": "ArenaNet", "group": "gaming"},
    "blizzard": {"service_id": "blizzard_entertainment", "name": "Blizzard Entertainment", "group": "gaming"},
    "bsg": {"service_id": "battlestate_games", "name": "Battlestate Games", "group": "gaming"},
    "cityofheroes": {"service_id": "city_of_heroes", "name": "City of Heroes", "group": "gaming"},
    "cod": {"service_id": "activision_blizzard", "name": "Activision Blizzard", "group": "gaming"},
    "daybreak": {"service_id": "daybreak_games", "name": "Daybreak Games", "group": "gaming"},
    "epicgames": {"service_id": "epic_games", "name": "Epic Games", "group": "gaming"},
    "frontier": {"service_id": "frontier_games", "name": "Frontier Games", "group": "gaming"},
    "neverwinter": {"service_id": "neverwinter", "name": "Neverwinter", "group": "gaming"},
    "nexusmods": {"service_id": "nexusmods", "name": "Nexus Mods", "group": "gaming"},
    "nintendo": {"service_id": "nintendo", "name": "Nintendo", "group": "gaming"},
    "origin": {"service_id": "origin", "name": "Origin", "group": "gaming"},
    "pathofexile": {"service_id": "path_of_exile", "name": "Path of Exile", "group": "gaming"},
    "renegadex": {"service_id": "renegade_x", "name": "Renegade X", "group": "gaming"},
    "riot": {"service_id": "riot_games", "name": "Riot Games", "group": "gaming"},
    "rockstar": {"service_id": "rockstar_games", "name": "Rockstar Games", "group": "gaming"},
    "sony": {"service_id": "playstation", "name": "PlayStation", "group": "gaming"},
    "square": {"service_id": "square_enix", "name": "Square Enix", "group": "gaming"},
    "steam": {"service_id": "steam", "name": "Steam", "group": "gaming"},
    "teso": {"service_id": "the_elder_scrolls_online", "name": "The Elder Scrolls Online", "group": "gaming"},
    "uplay": {"service_id": "ubisoft", "name": "Ubisoft", "group": "gaming"},
    "warframe": {"service_id": "warframe", "name": "Warframe", "group": "gaming"},
    "wargaming": {"service_id": "wargaming", "name": "Wargaming", "group": "gaming"},
    "xboxlive": {"service_id": "xboxlive", "name": "Xbox Live", "group": "gaming"},
}
SHADOWWHISPERER_DATING_OVERRIDES = {
    "badoo": {"service_id": "badoo", "name": "Badoo"},
    "badoocdn": {"service_id": "badoo", "name": "Badoo"},
    "boo": {"service_id": "boo", "name": "Boo"},
    "bumble": {"service_id": "bumble", "name": "Bumble"},
    "bumbcdn": {"service_id": "bumble", "name": "Bumble"},
    "bumblexternalstatic": {"service_id": "bumble", "name": "Bumble"},
    "coffeemeetsbagel": {"service_id": "coffee_meets_bagel", "name": "Coffee Meets Bagel"},
    "eharmony": {"service_id": "eharmony", "name": "eHarmony"},
    "happn": {"service_id": "happn", "name": "happn"},
    "her": {"service_id": "her", "name": "HER"},
    "hily": {"service_id": "hily", "name": "Hily"},
    "hinge": {"service_id": "hinge", "name": "Hinge"},
    "jaumo": {"service_id": "jaumo", "name": "Jaumo"},
    "match": {"service_id": "match", "name": "Match"},
    "okccdn": {"service_id": "okcupid", "name": "OkCupid"},
    "okcupid": {"service_id": "okcupid", "name": "OkCupid"},
    "pof": {"service_id": "plenty_of_fish", "name": "Plenty of Fish"},
    "skout": {"service_id": "skout", "name": "Skout"},
    "tantanapp": {"service_id": "tantan", "name": "TanTan"},
    "tancdn": {"service_id": "tantan", "name": "TanTan"},
    "tinder": {"service_id": "tinder", "name": "Tinder"},
    "weareher": {"service_id": "her", "name": "HER"},
    "zoosk": {"service_id": "zoosk", "name": "Zoosk"},
}
SHADOWWHISPERER_DATING_PATTERN_OVERRIDES = (
    (re.compile(r"^rdv\d+$"), {"service_id": "rdv", "name": "RDV"}),
)
SHADOWWHISPERER_DATING_NUMERIC_FAMILY_REGEX = re.compile(r"^(?P<base>[a-z][a-z-]{2,})(?P<number>\d{2,3})$")
SHADOWWHISPERER_DATING_NUMERIC_FAMILY_MIN_SIBLINGS = 3

# -----------------------------
# Utilities
# -----------------------------
# Enhanced domain regex to be more strict
DOMAIN_REGEX = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE
)


def is_valid_domain(domain: str) -> bool:
    """
    Validate domain name more thoroughly.
    
    Args:
        domain: Domain name to validate
        
    Returns:
        True if valid, False otherwise
    """
    if not domain or len(domain) > 253:
        return False
    
    # Remove trailing dot if present
    domain = domain.rstrip('.')
    
    # Check overall pattern
    if not DOMAIN_REGEX.match(domain):
        return False
    
    # Additional checks
    parts = domain.split('.')
    if len(parts) < 2:
        return False
    
    # Check each label
    for part in parts:
        if not part or len(part) > 63:
            return False
        if part.startswith('-') or part.endswith('-'):
            return False
    
    return True


def extract_domain_from_url(url: str) -> str:
    """
    Extract domain from URL using proper parsing.
    
    Args:
        url: URL to parse
        
    Returns:
        Extracted domain or empty string
    """
    try:
        # Add scheme if missing for proper parsing
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path.split('/')[0]
        
        # Remove port if present
        domain = domain.split(':')[0]
        
        # Remove www prefix
        domain = domain.lower()
        if domain.startswith('www.'):
            domain = domain[4:]
        
        return domain
    except Exception as e:
        logger.debug(f"Failed to parse URL '{url}': {e}")
        return ""


def extract_domains_from_adblock(text: str) -> Set[str]:
    """Extract domains from AdBlock format."""
    domains = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("!", "#", "[", "@")):
            continue
        
        # Handle ||domain^ format
        if line.startswith("||"):
            domain = line[2:].split("^")[0].strip()
        else:
            domain = line.split("^")[0].strip()
        
        # Clean up
        domain = domain.lstrip("*.").lower()
        
        if is_valid_domain(domain):
            domains.add(domain)
    
    return domains


def extract_domains_from_plain_list(text: str) -> Set[str]:
    """Extract domains from plain text list."""
    domains = set()
    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        
        if is_valid_domain(line):
            domains.add(line)
    
    return domains


def extract_domains_from_uklans_file(text: str) -> Set[str]:
    """
    Extract domains from UKLANS cache-domains files.

    The upstream format allows comments and leading wildcard entries like
    `*.example.com`. We normalize those into plain domains so the existing
    blocklist writer can deduplicate and emit them in hosts-file format.
    """
    domains = set()
    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue

        domain = line.split()[0]
        if domain.startswith("*."):
            domain = domain[2:]

        if is_valid_domain(domain):
            domains.add(domain)

    return domains


def extract_domains_from_hosts_file(text: str) -> Set[str]:
    """Extract domains from hosts file format."""
    domains = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        
        parts = line.split()
        if len(parts) >= 2:
            # Standard hosts format: IP domain
            domain = parts[1].lower()
        elif len(parts) == 1:
            # Just domain
            domain = parts[0].lower()
        else:
            continue
        
        if is_valid_domain(domain):
            domains.add(domain)
    
    return domains


def extract_domains_from_urlhaus(csv_text: str) -> Set[str]:
    """Extract domains from URLhaus CSV format."""
    domains = set()
    try:
        csv_lines = []
        for raw_line in csv_text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("#"):
                candidate = line.lstrip("#").strip()
                if candidate.lower().startswith("id,dateadded,url,"):
                    csv_lines.append(candidate)
                continue
            csv_lines.append(line)

        if not csv_lines:
            logger.warning("URLhaus feed did not contain a parseable CSV payload")
            return domains

        reader = csv.DictReader(StringIO("\n".join(csv_lines)))
        if not reader.fieldnames or "url" not in reader.fieldnames:
            logger.warning("URLhaus CSV header did not expose a 'url' column")
            return domains

        for row in reader:
            url = row.get("url", "").strip()
            if not url:
                continue
            
            domain = extract_domain_from_url(url)
            if is_valid_domain(domain):
                domains.add(domain)
    except Exception as e:
        logger.error(f"Failed to parse URLhaus CSV: {e}")
    
    return domains


def extract_domains_from_threatfox(payload) -> Set[str]:
    """Extract domain IOCs from a ThreatFox ``get_iocs`` API response.

    The API answers ``{"query_status": "ok", "data": [...]}`` with the indicator
    in ``ioc``; the retired file export used ``ioc_value`` under per-id keys.
    Both shapes are read so a fixture of either still parses. Anything other
    than ``ok`` (``no_result``, ``unknown_auth_key``) yields nothing, and the
    ``min_entries`` floor keeps the previous output.
    """
    domains: Set[str] = set()
    if not isinstance(payload, dict):
        return domains

    if "query_status" in payload:
        status = payload.get("query_status")
        if status != "ok":
            logger.warning(f"ThreatFox answered query_status={status!r}")
            return domains
        entries = payload.get("data")
        groups = [entries] if isinstance(entries, list) else []
    else:
        groups = [value for value in payload.values() if isinstance(value, list)]

    for entries in groups:
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if entry.get("ioc_type") != "domain":
                continue
            try:
                confidence = int(entry.get("confidence_level") or 0)
            except (TypeError, ValueError):
                continue
            if confidence < THREATFOX_MIN_CONFIDENCE:
                continue
            value = entry.get("ioc") or entry.get("ioc_value") or ""
            domain = str(value).lower().strip().rstrip(".")
            if is_valid_domain(domain):
                domains.add(domain)
    return domains


def ingest_urlhaus(csv_text: str, services_by_target: Dict) -> int:
    """Store the URLhaus feed, even when the payload parses to nothing.

    The target has to exist before the entry count is judged: ``min_entries`` is
    what turns a gate page served with HTTP 200 into a recorded optional failure
    that keeps the previously published file. Skipping the target instead made
    the source vanish from the run report - not a fetch failure, not retained -
    and let ``prune_stale_outputs`` delete the feed subscribers were pointed at.
    """
    domains = extract_domains_from_urlhaus(csv_text)
    services_by_target["urlhaus"]["group"] = "malware"
    services_by_target["urlhaus"]["name"] = "URLhaus"
    services_by_target["urlhaus"]["domains"].update(domains)
    if domains:
        logger.info(f"URLhaus: {len(domains)} domains")
    else:
        logger.warning(
            "URLhaus returned no usable domains; its min_entries floor keeps the previous output"
        )
    return len(domains)


def extract_domains_from_openphish(text: str) -> Set[str]:
    """Extract domains from OpenPhish feed."""
    domains = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        
        domain = extract_domain_from_url(line)
        if is_valid_domain(domain):
            domains.add(domain)
    
    return domains


def extract_domains_from_sslbl(csv_text: str) -> Set[str]:
    """Extract domains from SSL Blacklist CSV."""
    domains = set()
    for line in csv_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        
        # CSV format, check all fields for domains
        parts = line.split(",")
        for part in parts:
            part = part.strip().strip('"').lower()
            if is_valid_domain(part):
                domains.add(part)
    
    return domains


def extract_domains_from_phishtank(json_data: List[Dict]) -> Set[str]:
    """Extract domains from PhishTank JSON."""
    domains = set()
    if not isinstance(json_data, list):
        logger.warning("PhishTank data is not a list")
        return domains
    
    for entry in json_data:
        if not isinstance(entry, dict):
            continue
        
        # Only include verified entries
        if entry.get("verified") != "yes":
            continue
        
        url = entry.get("url", "").strip()
        if not url:
            continue
        
        domain = extract_domain_from_url(url)
        if is_valid_domain(domain):
            domains.add(domain)
    
    return domains


def extract_domains_from_ut1_tarball(tar_content: bytes) -> Set[str]:
    """Extract domains from UT1 tarball."""
    domains = set()
    try:
        with tarfile.open(fileobj=BytesIO(tar_content), mode="r:gz") as tar:
            for member in tar.getmembers():
                if member.isfile() and "domains" in member.name:
                    f = tar.extractfile(member)
                    if not f:
                        continue
                    
                    content = f.read().decode("utf-8", errors="ignore")
                    for line in content.splitlines():
                        line = line.strip().lower()
                        if not line or line.startswith("#"):
                            continue
                        
                        if is_valid_domain(line):
                            domains.add(line)
    except Exception as e:
        logger.error(f"Failed to extract UT1 tarball: {e}")
    
    return domains


def ensure_dir(path: Path) -> None:
    """Ensure directory exists."""
    path.mkdir(parents=True, exist_ok=True)


def make_service_record() -> Dict[str, object]:
    """Return the default mutable record used for a service target."""
    return {
        "group": "",
        "name": "",
        "domains": set(),
        "preserve_subdomains": False,
        "source_urls": set(),
    }


#: Query parameters that carry a credential. A source URL is published in the
#: feed header and in `feed_inventory.json`, so anything that authenticates has
#: to be replaced before it leaves this process.
CREDENTIAL_QUERY_KEYS = frozenset(
    {
        "auth",
        "auth_key",
        "authkey",
        "apikey",
        "api_key",
        "key",
        "token",
        "access_token",
        "sig",
        "signature",
        "password",
    }
)


def scrub_source_url(url: str) -> str:
    """Return a source URL with userinfo and credential parameters removed.

    The published header and the inventory both name the upstream, and neither is
    a place for a key. Stripping is deliberate rather than cosmetic: a scrubbed
    URL still identifies the source, so an operator can check it by hand.
    """
    parts = urlsplit(redact_secrets(url))
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        kept = []
        for pair in query.split("&"):
            name = pair.split("=", 1)[0]
            if name.lower() in CREDENTIAL_QUERY_KEYS:
                kept.append(f"{name}=REDACTED")
            else:
                kept.append(pair)
        query = "&".join(kept)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def record_source_url(services_by_target: Dict, service_id: str, url: Optional[str]) -> None:
    """Record the URL a service's domains were actually fetched from.

    Called only after a successful fetch, so the header names an upstream that
    answered rather than one the run merely intended to read.
    """
    # Membership, not `.get`: the target map is a defaultdict, so `.get` would
    # answer None for a real key that simply has not been created yet, and it
    # must not create one here.
    if service_id not in services_by_target or not url:
        return
    record = services_by_target[service_id]
    urls = record.setdefault("source_urls", set())
    if isinstance(urls, set):
        urls.add(scrub_source_url(url))


def format_source_lines(urls: Iterable[str], comment_prefix: str) -> str:
    """Render one `Source:` header line per upstream, in a stable order."""
    return "".join(f"{comment_prefix} Source: {url}\n" for url in sorted(set(urls)))


def curated_service_ids() -> Set[str]:
    """Return the service ids whose domains come from this repo, not a URL.

    Those services have no upstream to name, so a missing `Source:` line is the
    honest answer for them rather than a lost provenance record. Everything else
    is fetched, and a fetched service that cannot say where from is a defect.
    """
    return {service_id for service_id in load_custom_domains() if not service_id.startswith("_")}


def get_output_profile(profile_name: str) -> Dict[str, object]:
    """Return one output profile definition."""
    return OUTPUT_PROFILES[profile_name]


def should_include_in_profile(service_id: str, svc_data: Dict, profile: Dict) -> bool:
    """Return True when a service should be emitted for the given output profile."""
    if not svc_data.get("domains") or not svc_data.get("group"):
        return False

    include_groups = profile.get("include_groups")
    if not include_groups:
        return True

    return svc_data["group"] in include_groups


def preserve_subdomains_for_profile(service_id: str, svc_data: Dict, profile: Dict) -> bool:
    """Resolve whether this service should keep exact hostnames in an output profile."""
    if svc_data.get("preserve_subdomains", False):
        return True

    if svc_data.get("group") in profile.get("force_exact_groups", set()):
        return True

    return service_id in profile.get("force_exact_services", set())


def format_output_label(format_name: str, preserve_subdomains: bool) -> str:
    """Return a human-readable note describing how one output is encoded."""
    if format_name == "rpz":
        if preserve_subdomains:
            return "; Format: RPZ (exact hostnames preserved)"
        return "; Format: RPZ (registrable domains plus wildcard subdomains)"

    if preserve_subdomains:
        return "# Format: Hosts file (0.0.0.0 hostname) - exact hostnames preserved"
    return "# Format: Hosts file (0.0.0.0 domain.com) - blocks the domain, not its subdomains"


def humanize_service_name(service_id: str) -> str:
    """Convert a service id into a readable display name."""
    return service_id.replace("_", " ").replace("-", " ").title()


def github_slug(text: str) -> str:
    """The anchor GitHub generates for a heading.

    Lowercase; drop everything that is not a letter, digit, space, hyphen or underscore
    (emoji and `&` go); then replace each space with a hyphen — one hyphen per space,
    which is why "Abuse & Malvertising" anchors as `abuse--malvertising`, not
    `abuse-malvertising`.
    """
    cleaned = re.sub(r"[^\w\- ]", "", text.lower())
    return cleaned.replace(" ", "-")


def get_category_anchor(group: str) -> str:
    """Return the markdown anchor used for a category section heading.

    The heading is emitted from the label (`### Abuse & Malvertising`), not from the
    group id, so the anchor has to be the label's slug: `#abuse-hoster` never matched
    `### Badware Hosters` and the category table's links went nowhere.
    """
    label = OUTPUT_CATEGORY_META.get(group, {}).get("label") or humanize_service_name(group)
    return "#" + github_slug(label)


def get_uklans_target(service_name: str, description: str = "") -> Dict[str, str]:
    """
    Map a UKLANS source into the local service model.

    Known services are merged into existing gaming targets where possible so
    the generated README stays tidy and overlapping domains enrich the same
    per-service blocklist.
    """
    if service_name in UKLANS_SERVICE_OVERRIDES:
        return UKLANS_SERVICE_OVERRIDES[service_name]

    display_name = description.replace("CDN for ", "").strip() or humanize_service_name(service_name)
    service_id = re.sub(r"[^a-z0-9]+", "_", service_name.lower()).strip("_")
    return {"service_id": service_id, "name": display_name, "group": "gaming"}


def get_brand_key_from_root_domain(root_domain: str) -> str:
    """Return the left-hand brand label for a registrable domain."""
    labels = [label for label in root_domain.lower().strip(".").split(".") if label]
    if not labels:
        return ""

    public_suffix = get_public_suffix(root_domain)
    suffix_labels = public_suffix.split(".") if public_suffix else [labels[-1]]
    if len(labels) <= len(suffix_labels):
        return labels[0]

    return ".".join(labels[: len(labels) - len(suffix_labels)])


def get_shadowwhisperer_dating_override(brand_key: str) -> Optional[Dict[str, str]]:
    """Return an explicit dating service mapping for imported discovery domains."""
    override = SHADOWWHISPERER_DATING_OVERRIDES.get(brand_key)
    if override:
        return override

    for pattern, pattern_override in SHADOWWHISPERER_DATING_PATTERN_OVERRIDES:
        if pattern.match(brand_key):
            return pattern_override

    return None


def build_shadowwhisperer_numeric_family_overrides(domains: Set[str]) -> Dict[str, Dict[str, str]]:
    """
    Build source-scoped overrides for numbered dating-domain families.

    This lets imported discovery feeds collapse obvious shard families like
    `dial01.fr` through `dial95.fr` into one local service record without
    applying broad regex merging across unrelated categories.
    """
    family_members: Dict[str, Set[str]] = defaultdict(set)

    for domain in domains:
        root_domain = get_root_domain(domain)
        brand_key = get_brand_key_from_root_domain(root_domain)
        if not brand_key:
            continue

        if SHADOWWHISPERER_DATING_OVERRIDES.get(brand_key):
            continue
        if any(pattern.match(brand_key) for pattern, _ in SHADOWWHISPERER_DATING_PATTERN_OVERRIDES):
            continue

        match = SHADOWWHISPERER_DATING_NUMERIC_FAMILY_REGEX.match(brand_key)
        if not match:
            continue

        family_members[match.group("base")].add(brand_key)

    overrides: Dict[str, Dict[str, str]] = {}
    for base_key, members in family_members.items():
        if len(members) < SHADOWWHISPERER_DATING_NUMERIC_FAMILY_MIN_SIBLINGS:
            continue

        service_id = re.sub(r"[^a-z0-9]+", "_", base_key.lower()).strip("_")
        if not service_id:
            continue

        override = {"service_id": service_id, "name": humanize_service_name(service_id)}
        for member in members:
            overrides[member] = override

    return overrides


def get_unique_service_id(
    services_by_target: Dict,
    service_id: str,
    group: str,
) -> str:
    """Return a service id that will not collide with another category."""
    existing_group = services_by_target[service_id]["group"]
    if not existing_group or existing_group == group:
        return service_id

    candidate = f"{group}_{service_id}"
    if not services_by_target[candidate]["group"] or services_by_target[candidate]["group"] == group:
        return candidate

    counter = 2
    while True:
        candidate = f"{group}_{service_id}_{counter}"
        if not services_by_target[candidate]["group"] or services_by_target[candidate]["group"] == group:
            return candidate
        counter += 1


def add_shadowwhisperer_dating_domains(
    services_by_target: Dict,
    domains: Set[str],
    source_url: Optional[str] = None,
) -> int:
    """
    Expand imported dating domains into per-service records.

    The dating feed is used as discovery input, but the repo should expose
    dating services uniformly as individual service files instead of a single
    upstream-branded source file.
    """
    added_roots = 0
    numeric_family_overrides = build_shadowwhisperer_numeric_family_overrides(domains)

    for domain in domains:
        root_domain = get_root_domain(domain)
        brand_key = get_brand_key_from_root_domain(root_domain)
        if not brand_key:
            continue

        override = get_shadowwhisperer_dating_override(brand_key)
        if not override:
            override = numeric_family_overrides.get(brand_key)
        if override:
            service_id = override["service_id"]
            display_name = override["name"]
        else:
            service_id = re.sub(r"[^a-z0-9]+", "_", brand_key.lower()).strip("_")
            if not service_id:
                continue
            display_name = humanize_service_name(service_id)

        service_id = get_unique_service_id(services_by_target, service_id, "dating")
        services_by_target[service_id]["group"] = "dating"
        if not services_by_target[service_id]["name"]:
            services_by_target[service_id]["name"] = display_name
        services_by_target[service_id]["domains"].add(root_domain)
        record_source_url(services_by_target, service_id, source_url)
        added_roots += 1

    return added_roots


def load_custom_domains() -> Dict[str, List[str]]:
    """
    Load custom domain additions from JSON file(s).
    
    Returns:
        Dictionary mapping service_id to list of domains
    """
    existing_files = [path for path in CUSTOM_DOMAINS_FILES if path.exists()]
    if not existing_files:
        searched = ", ".join(str(path) for path in CUSTOM_DOMAINS_FILES)
        logger.info(f"No custom domains file found. Checked: {searched}")
        return {}
    
    try:
        custom_domains = {}
        for path in existing_files:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if not isinstance(data, dict):
                logger.warning(f"Skipping custom domains file with invalid structure: {path}")
                continue
            custom_domains.update(data)

        logger.info(
            "Loaded custom domains from %s",
            ", ".join(str(path) for path in existing_files),
        )
        return custom_domains
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON in custom domains file: {e}")
        return {}
    except Exception as e:
        logger.error(f"Failed to load custom domains: {e}")
        return {}


def load_source_policies() -> Dict:
    """
    Load source validation/filter policies from JSON.

    Returns:
        Policy dictionary or empty configuration on failure.
    """
    if not SOURCE_POLICIES_FILE.exists():
        logger.info(f"No source policies file found at {SOURCE_POLICIES_FILE}")
        return {}

    try:
        with open(SOURCE_POLICIES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            logger.warning("Source policies must be a JSON object")
            return {}
        logger.info("Loaded source policies from %s", SOURCE_POLICIES_FILE)
        return data
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON in source policies file: {e}")
        return {}
    except Exception as e:
        logger.error(f"Failed to load source policies: {e}")
        return {}


def _merge_unique(items: List[str]) -> List[str]:
    """Preserve list order while removing duplicates."""
    seen = set()
    merged = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        merged.append(item)
    return merged


def domain_matches_suffix(domain: str, suffix: str) -> bool:
    """Return True when the domain is the suffix or sits below it."""
    domain = domain.lower().strip(".")
    suffix = suffix.lower().strip(".")
    return domain == suffix or domain.endswith(f".{suffix}")


def merge_policy_layers(*layers: Optional[Dict]) -> Dict:
    """Merge default/category/service policy layers into one effective policy."""
    merged = {
        "mode": "registrable",
        "forbid_public_suffix_entries": True,
        "allow_shared_hosts": False,
        "must_exist": False,
        "required": True,
        "max_delta_pct": None,
        "min_baseline_count_for_delta": 5,
        "min_entries": 0,
        "exclude_exact": [],
        "exclude_suffix": [],
        "required_domains": [],
        "group": None,
    }

    list_keys = ("exclude_exact", "exclude_suffix", "required_domains")
    scalar_keys = (
        "mode",
        "forbid_public_suffix_entries",
        "allow_shared_hosts",
        "must_exist",
        "required",
        "max_delta_pct",
        "min_baseline_count_for_delta",
        "min_entries",
        "group",
    )

    for layer in layers:
        if not isinstance(layer, dict):
            continue
        for key in scalar_keys:
            if key in layer:
                merged[key] = layer[key]
        for key in list_keys:
            values = layer.get(key, [])
            if isinstance(values, list):
                merged[key].extend(str(value).lower().strip(".") for value in values if value)

    for key in list_keys:
        merged[key] = _merge_unique(merged[key])

    return merged


def get_effective_policy(policies: Dict, group: str, service_id: str) -> Dict:
    """Resolve the effective policy for a service/category pair."""
    return merge_policy_layers(
        policies.get("defaults"),
        policies.get("categories", {}).get(group, {}),
        policies.get("services", {}).get(service_id, {}),
    )


def apply_custom_domains(services_by_target: Dict, custom_domains: Dict) -> None:
    """
    Apply custom domain additions from custom_domains.json.
    
    Supports two formats:
    1. Simple: "service_id": ["domain1.com", "domain2.com"]
    2. Detailed: "service_id": {"category": "adult", "name": "Display Name", "domains": ["domain.com"]}
    
    Args:
        services_by_target: Dictionary of services to update
        custom_domains: Dictionary from JSON file
    """
    for service_id, config in custom_domains.items():
        # Skip comment keys
        if service_id.startswith("_"):
            continue
        
        # Determine format and extract data
        if isinstance(config, list):
            # Simple format: ["domain1.com", "domain2.com"]
            domain_list = config
            category = None  # Will auto-categorize
            display_name = None  # Will auto-generate
            preserve_subdomains = False
        elif isinstance(config, dict):
            # Detailed format: {"category": "adult", "name": "Grindr", "domains": [...]}
            domain_list = config.get("domains", [])
            category = config.get("category")
            display_name = config.get("name")
            preserve_subdomains = bool(config.get("preserve_subdomains", False))
        else:
            logger.warning(f"Invalid format for service '{service_id}' - must be list or dict")
            continue
        
        if not domain_list:
            logger.warning(f"No domains specified for service '{service_id}'")
            continue
        
        # Validate and add domains
        valid_domains = set()
        for domain in domain_list:
            domain = str(domain).lower().strip()
            if is_valid_domain(domain):
                valid_domains.add(domain)
            else:
                logger.warning(f"Invalid custom domain '{domain}' for service '{service_id}'")
        
        if not valid_domains:
            continue

        # `apply_custom_domains` runs after every feed ingest, so a service that
        # already holds domains was fed from an upstream and the curated entry is
        # an addition to a fed service, not that service's only source. Remember
        # it: the publish gate must not treat such a service as curated-only and
        # let it ship without naming an upstream.
        arrived_from_feed = bool(services_by_target[service_id]["domains"]) if service_id in services_by_target else False

        # If service doesn't exist, create it
        if service_id not in services_by_target or not services_by_target[service_id]["group"]:
            # Determine category
            if category:
                # Use explicitly provided category
                group = category.lower()
            else:
                # Auto-categorize based on service name
                if any(keyword in service_id.lower() for keyword in ["dating", "tinder", "bumble", "grindr", "hinge", "onlyfans", "match", "pof"]):
                    group = "adult"
                else:
                    group = "misc"
            
            # Determine display name
            if display_name:
                name = display_name
            else:
                name = service_id.replace("_", " ").title()
            
            services_by_target[service_id]["group"] = group
            services_by_target[service_id]["name"] = name
            services_by_target[service_id]["domains"] = set()
            services_by_target[service_id]["preserve_subdomains"] = False
            logger.info(f"Created new service '{service_id}' in category '{group}' as '{name}'")

        if category and category.lower() == "dns" and not preserve_subdomains:
            preserve_subdomains = True

        if preserve_subdomains:
            services_by_target[service_id]["preserve_subdomains"] = True
        
        # Add custom domains
        services_by_target[service_id]["domains"].update(valid_domains)
        if arrived_from_feed:
            services_by_target[service_id]["fed_domains"] = True
        logger.info(f"Added {len(valid_domains)} custom domain(s) to '{service_id}'")


def apply_source_policies(services_by_target: Dict, policies: Dict) -> None:
    """
    Apply repo-local source policies before writing generated files.

    The first pass focuses on explicit exclusions and mode overrides so noisy
    shared infrastructure entries can be trimmed without hard-coding those
    decisions in Python.
    """
    if not policies:
        return

    for service_id, svc_data in services_by_target.items():
        domains = svc_data.get("domains")
        group = svc_data.get("group", "")
        if not domains or not group:
            continue

        effective_policy = get_effective_policy(policies, group, service_id)
        if effective_policy.get("mode") == "exact":
            svc_data["preserve_subdomains"] = True

        forbid_public_suffix_entries = effective_policy.get("forbid_public_suffix_entries", True)
        exclude_exact = set(effective_policy.get("exclude_exact", []))
        exclude_suffix = effective_policy.get("exclude_suffix", [])
        if not forbid_public_suffix_entries and not exclude_exact and not exclude_suffix:
            continue

        filtered_domains = set()
        removed_domains = []

        for domain in domains:
            candidate = domain.lower().strip(".")
            if forbid_public_suffix_entries:
                public_suffix = get_public_suffix(candidate)
                if public_suffix and candidate == public_suffix:
                    removed_domains.append(candidate)
                    continue
            if candidate in exclude_exact:
                removed_domains.append(candidate)
                continue
            if any(domain_matches_suffix(candidate, suffix) for suffix in exclude_suffix):
                removed_domains.append(candidate)
                continue
            filtered_domains.add(candidate)

        if removed_domains:
            preview = ", ".join(sorted(removed_domains)[:5])
            if len(removed_domains) > 5:
                preview += ", ..."
            logger.info(
                "Policy filtered %d domain(s) from %s/%s: %s",
                len(removed_domains),
                group,
                service_id,
                preview,
            )

        svc_data["domains"] = filtered_domains


def enforce_min_entries(services_by_target: Dict, policies: Dict) -> List[str]:
    """
    Refuse to publish a source whose parsed payload is below its policy floor.

    A gate or error page served with HTTP 200 parses into a handful of entries.
    Writing that out replaces a good list with junk, so any source under its
    ``min_entries`` floor is reported as a source failure and dropped from this
    run: its previous output is kept, and a required source aborts the run
    before anything is written.

    Returns:
        The service ids that were dropped for falling below their floor.
    """
    if not policies:
        return []

    dropped: List[str] = []
    for service_id, svc_data in list(services_by_target.items()):
        group = svc_data.get("group", "")
        effective_policy = get_effective_policy(policies, group, service_id)
        min_entries = effective_policy.get("min_entries") or 0
        if min_entries <= 0:
            continue

        observed = len(svc_data.get("domains") or ())
        if observed >= min_entries:
            continue

        if any(entry.get("service") == service_id for entry in SOURCE_FAILURES):
            # Already reported as unreadable; do not count the source twice.
            dropped.append(service_id)
            continue

        reason = f"parsed {observed} entries, below min_entries {min_entries}"
        record_source_failure(service_id, reason, service_id)
        logger.error("%s: %s — refusing to write it as a list", service_id, reason)
        dropped.append(service_id)

    for service_id in dropped:
        services_by_target.pop(service_id, None)

    return dropped


def build_existing_domains_index(services_by_target: Dict) -> Dict[str, str]:
    """
    Build an index of all existing domains and which service they belong to.
    Used for deduplication.
    
    Args:
        services_by_target: Dictionary of all services
        
    Returns:
        Dictionary mapping domain -> service_id
    """
    domain_index = {}
    
    for service_id, svc_data in services_by_target.items():
        if not svc_data.get("domains"):
            continue
        
        for domain in svc_data["domains"]:
            root = get_root_domain(domain)
            # Only index non-adult services (we want adult lists checked against these)
            if svc_data["group"] != "adult":
                domain_index[root] = service_id
    
    return domain_index


def clean_adult_content(adult_domains: Set[str], existing_domains: Dict[str, str]) -> Set[str]:
    """
    Remove domains that already exist in other (non-adult) services.
    This prevents legitimate services like Netflix/Discord from appearing in adult lists.
    
    Args:
        adult_domains: Set of domains from adult content feeds
        existing_domains: Index of existing domains -> service_id
        
    Returns:
        Cleaned set with duplicates removed
    """
    original_count = len(adult_domains)
    cleaned = set()
    removed = []
    
    for domain in adult_domains:
        root = get_root_domain(domain)
        
        # Check if this domain exists in a non-adult service
        if root in existing_domains:
            removed.append(f"{root} (in {existing_domains[root]})")
        else:
            cleaned.add(domain)
    
    removed_count = original_count - len(cleaned)
    if removed_count > 0:
        logger.info(f"Removed {removed_count} domains already in other services from adult feeds")
        if removed_count <= 20:  # Only show details if not too many
            logger.debug(f"Removed: {', '.join(removed[:20])}")
    
    return cleaned


def get_root_domain(domain: str) -> str:
    """
    Extract the registrable domain from a hostname.

    Uses the Public Suffix List when available so domains like
    `store.example.co.uk` are reduced to `example.co.uk` instead of `co.uk`.
    If the PSL cannot be fetched, falls back to a heuristic for common
    multi-label country-code suffixes.
    
    Args:
        domain: Full domain name
        
    Returns:
        Registrable domain (e.g., example.com from sub.example.com)
    """
    labels = [label for label in domain.lower().strip('.').split('.') if label]
    if len(labels) < 2:
        return domain.lower().strip('.')

    public_suffix = get_public_suffix(domain)
    suffix_labels = public_suffix.split('.') if public_suffix else [labels[-1]]

    if len(labels) <= len(suffix_labels):
        return '.'.join(labels)

    return '.'.join(labels[-(len(suffix_labels) + 1):])


def get_public_suffix(domain: str) -> str:
    """Return the public suffix for a domain using PSL rules when possible."""
    labels = [label for label in domain.lower().strip('.').split('.') if label]
    if not labels:
        return ""

    rules = get_public_suffix_rules()
    if rules is None:
        return get_fallback_public_suffix(labels)

    exact_rules, wildcard_rules, exception_rules = rules
    matches = [labels[-1]]

    for idx in range(len(labels)):
        candidate = ".".join(labels[idx:])
        if candidate in exception_rules:
            return ".".join(labels[idx + 1:])
        if candidate in exact_rules:
            matches.append(candidate)
        if idx + 1 < len(labels) and ".".join(labels[idx + 1:]) in wildcard_rules:
            matches.append(candidate)

    return max(matches, key=lambda item: item.count("."))


def get_fallback_public_suffix(labels: List[str]) -> str:
    """Heuristic fallback for common multi-label public suffixes."""
    if (
        len(labels) >= 2
        and len(labels[-1]) == 2
        and labels[-2] in COMMON_SECOND_LEVEL_REGISTRIES
    ):
        return ".".join(labels[-2:])

    return labels[-1]


@lru_cache(maxsize=1)
def get_public_suffix_rules() -> Optional[tuple]:
    """
    Fetch and parse the Public Suffix List.

    Returns a tuple of exact, wildcard, and exception rule sets. Falls back to
    a heuristic if the list cannot be fetched.
    """
    text = fetch_text(PUBLIC_SUFFIX_LIST_URL)
    if not text:
        logger.warning("Falling back to heuristic public suffix parsing")
        return None

    exact_rules = set()
    wildcard_rules = set()
    exception_rules = set()

    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line.startswith("//"):
            continue
        if line.startswith("!"):
            exception_rules.add(line[1:])
        elif line.startswith("*."):
            wildcard_rules.add(line[2:])
        else:
            exact_rules.add(line)

    logger.info(
        "Loaded %d public suffix rules",
        len(exact_rules) + len(wildcard_rules) + len(exception_rules),
    )
    return exact_rules, wildcard_rules, exception_rules


def atomic_write_text(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` without ever destroying the previous file.

    The content is rendered to a sibling temporary file and then swapped in with
    ``os.replace``, which is atomic on POSIX. A published feed is fetched straight
    from the repository, so a writer that truncates in place serves a half-written
    list for as long as the write takes, and forever if the run is killed midway.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp")
    try:
        tmp_path.write_text(content, encoding="utf-8")
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def write_domain_file(
    path: Path,
    domains: Set[str],
    header: Optional[str] = None,
    preserve_subdomains: bool = False,
    exclude_exact: Optional[Set[str]] = None,
) -> tuple:
    """
    Write domains to file with header in Pi-hole/AdGuard compatible format.
    Uses wildcard format to ensure ALL subdomains are blocked.
    
    Args:
        path: Output file path
        domains: Set of domains to write
        header: Optional header text
        
    Returns:
        Tuple of (domain_count, size_in_mb)
        
    Raises:
        ValueError: If file size exceeds limit
    """
    ensure_dir(path.parent)
    sorted_domains = normalize_domains(domains, preserve_subdomains, exclude_exact)
    
    content = ""
    if header:
        content += header.rstrip() + "\n\n"
    
    # Pi-hole format: Use wildcard to block all subdomains
    # Format: 0.0.0.0 domain.com
    # This ensures *.domain.com is blocked
    for domain in sorted_domains:
        content += f"0.0.0.0 {domain}\n"
    
    size_mb = len(content.encode("utf-8")) / (1024 * 1024)
    if size_mb > MAX_FILE_SIZE_MB:
        raise ValueError(f"{path} exceeds {MAX_FILE_SIZE_MB}MB ({size_mb:.2f}MB)")
    
    atomic_write_text(path, content)
    return len(sorted_domains), size_mb


def normalize_domains(
    domains: Set[str],
    preserve_subdomains: bool = False,
    exclude_exact: Optional[Set[str]] = None,
) -> List[str]:
    """Normalize domains for an output profile and return a sorted unique list.

    ``exclude_exact`` is applied to the *published* names, after normalization.
    A registrable-domain profile collapses ``collector.github.com`` to
    ``github.com``, so filtering only the pre-normalized set lets an excluded
    apex back into the file through a listed subdomain.
    """
    excluded = {value.lower().strip(".") for value in (exclude_exact or set())}
    normalized_domains = set()
    for domain in domains:
        candidate = domain.lower().strip(".")
        if not candidate:
            continue
        if preserve_subdomains:
            normalized_domains.add(candidate)
        else:
            normalized_domains.add(get_root_domain(candidate))

    if excluded:
        normalized_domains = {name for name in normalized_domains if name not in excluded}

    return sorted(normalized_domains)


#: Last SOA serial emitted by this process. The old ``YYYYMMDDHH`` serial
#: repeated for every run inside the same hour, so a second run looked like the
#: same zone version to a secondary resolver.
_LAST_RPZ_SERIAL = 0


#: The zone origin the README and the walkthrough tell subscribers to name when
#: they point an ``rpz:`` clause at one of these files. Owners are published
#: without a trailing dot, which makes them relative to this origin, so the
#: budget for an owner is this origin's length subtracted from the DNS limit.
#: Keep this equal to the documented value: a budget that does not account for
#: the origin is how a published zone becomes unloadable.
RPZ_ZONE_ORIGIN = "dnsb-security.rpz"


def wire_name_length(name: str) -> int:
    """Uncompressed wire length of ``name`` as a DNS owner name (no root byte)."""
    return sum(len(label) + 1 for label in name.split(".")) + 1


#: Longest relative owner, in wire bytes, that still fits inside
#: :data:`RPZ_ZONE_ORIGIN`. An owner of ``n`` wire bytes becomes ``n - 1 +
#: len(origin)`` bytes once the origin is appended, and the DNS limit is 255, so
#: the budget is ``255 - len(origin) + 1`` = 237 for ``dnsb-security.rpz``.
#: Measured against Unbound 1.22: 237 loads, 238 is rejected. This is one owner
#: in a published file being over the line costs the subscriber the *whole*
#: zone -- Unbound refuses the file, not the record -- so the generator drops
#: such a name and says so in the header rather than publishing it.
MAX_RPZ_NAME_WIRE = 255 - wire_name_length(RPZ_ZONE_ORIGIN) + 1


def rpz_serial(now: Optional[datetime] = None) -> int:
    """Return a strictly increasing 32-bit SOA serial for the RPZ zone files.

    The serial is seconds since the Unix epoch: it advances on every run (so
    two runs in one hour no longer collide), stays inside the unsigned 32-bit
    field RFC 1035 serial arithmetic requires until 2106, and is timezone
    independent. Writes inside the same second are bumped by one so a rapid
    pair of generations never emits an identical serial either.
    """
    global _LAST_RPZ_SERIAL
    moment = now or datetime.now(timezone.utc)
    current = int(moment.timestamp())
    _LAST_RPZ_SERIAL = max(current, _LAST_RPZ_SERIAL + 1)
    return _LAST_RPZ_SERIAL


def write_rpz_file(
    path: Path,
    domains: Set[str],
    header: Optional[str] = None,
    preserve_subdomains: bool = False,
    exclude_exact: Optional[Set[str]] = None,
) -> tuple:
    """
    Write domains to a compact RPZ zone file.

    Exact-host profiles emit one `CNAME .` rule per hostname. Registrable-domain
    profiles also emit a wildcard rule so subdomains are covered in RPZ-aware
    resolvers.
    """
    ensure_dir(path.parent)
    sorted_domains = normalize_domains(domains, preserve_subdomains, exclude_exact)
    # A name that cannot survive the zone origin cannot be published: one bad
    # owner name makes Unbound reject the entire zone file, so the subscriber
    # loses every entry in it. Drop and count instead.
    too_long = [d for d in sorted_domains if wire_name_length(d) > MAX_RPZ_NAME_WIRE]
    if too_long:
        sorted_domains = [d for d in sorted_domains if wire_name_length(d) <= MAX_RPZ_NAME_WIRE]
    serial = rpz_serial()

    lines = []
    if header:
        for raw_line in header.rstrip().splitlines():
            stripped = raw_line.lstrip("#; ").rstrip()
            lines.append(f"; {stripped}" if stripped else ";")
        lines.append("")
    if too_long:
        # Never a silent drop: whoever reads the file sees that an entry is missing
        # and why, even when the profile passed no header.
        lines.append(
            f"; Dropped: {len(too_long)} name(s) too long to encode in a DNS zone "
            f"(over {MAX_RPZ_NAME_WIRE} wire bytes inside the {RPZ_ZONE_ORIGIN}. origin)"
        )

    lines.extend(
        [
            "$TTL 300",
            f"@ 300 IN SOA localhost. root.localhost. {serial} 3600 900 1209600 300",
            "@ 300 IN NS localhost.",
            "",
        ]
    )

    for domain in sorted_domains:
        lines.append(f"{domain} CNAME .")
        if not preserve_subdomains:
            lines.append(f"*.{domain} CNAME .")

    content = "\n".join(lines) + "\n"
    size_mb = len(content.encode("utf-8")) / (1024 * 1024)
    if size_mb > MAX_FILE_SIZE_MB:
        raise ValueError(f"{path} exceeds {MAX_FILE_SIZE_MB}MB ({size_mb:.2f}MB)")

    atomic_write_text(path, content)
    return len(sorted_domains), size_mb


# -----------------------------
# Fetchers with retry logic
# -----------------------------
#: Every upstream URL that could not be read in this run. The generator refuses
#: to write outputs while a *required* source is outstanding, and keeps the last
#: good file for any optional source that failed.
SOURCE_FAILURES: List[Dict[str, Optional[str]]] = []

#: Previous output files for these services are kept even though this run did not
#: rewrite them, so an optional feed outage cannot delete a published list.
PRUNE_PROTECTED_SERVICES: Set[str] = set()

#: An optional source may be unavailable without failing the build, but a run
#: where several optional feeds are gone means something systemic is wrong.
MAX_OPTIONAL_SOURCE_FAILURES = 3


def record_source_failure(url: str, reason: str, service: Optional[str] = None) -> None:
    """Record an upstream that could not be read, deduplicated by URL.

    Both the URL and the reason are redacted: they reach the committed quality
    report, and a request exception quotes the URL it failed on.
    """
    url = redact_secrets(url)
    reason = redact_secrets(reason)
    for entry in SOURCE_FAILURES:
        if entry["url"] == url:
            entry["reason"] = reason
            if service:
                entry["service"] = service
            return
    SOURCE_FAILURES.append({"url": url, "reason": reason, "service": service})


class SourceUnavailableError(RuntimeError):
    """Raised when one or more upstream sources could not be read."""


def tag_source_failure(url: str, service: str) -> None:
    """Attach a service id to an already-recorded failure for the same URL."""
    url = redact_secrets(url)
    for entry in SOURCE_FAILURES:
        if entry["url"] == url:
            entry["service"] = service
            return


def attribute_source_failure(url: str, service: str, reason: str = "unavailable") -> None:
    """Attach a failure to a service, recording one when the fetch layer made none.

    Only the services marked ``required: false`` in ``source_policies.json`` may
    fail without stopping the run, and that decision keys off the service id
    (``is_source_required(None)`` is deliberately true). A fallback URL that
    records its own untagged failure therefore reads as required and aborts the
    publish for a feed that is allowed to be missing.
    """
    url = redact_secrets(url)
    reason = redact_secrets(reason)
    for entry in SOURCE_FAILURES:
        if entry["url"] == url:
            entry["service"] = service
            return
    SOURCE_FAILURES.append({"url": url, "reason": reason, "service": service})



def record_phishtank_outage() -> None:
    """Attribute a PhishTank outage to the feed, across both of its URLs.

    The primary endpoint and the curl gzip fallback are the same optional feed.
    Leaving the fallback's failure untagged made ``is_source_required`` read a
    survivable outage as required, and one optional feed then stopped the whole
    publish.
    """
    attribute_source_failure(PHISHTANK_URL, "phishtank")
    attribute_source_failure(PHISHTANK_GZ_URL, "phishtank")


def clear_source_failure(url: str) -> None:
    """Forget a recorded failure, for sources with a successful fallback path."""
    url = redact_secrets(url)
    SOURCE_FAILURES[:] = [entry for entry in SOURCE_FAILURES if entry["url"] != url]


def is_source_required(service_id: Optional[str], policies: Optional[Dict]) -> bool:
    """Return True when a service must load for the run to be considered good."""
    if not service_id:
        # An untagged failure cannot be proven survivable, so treat it as required.
        return True
    if not policies:
        return True
    service_policy = policies.get("services", {}).get(service_id, {})
    group = service_policy.get("group")
    effective = get_effective_policy(policies, group, service_id)
    return bool(effective.get("required", True))


def split_source_failures(
    failures: Optional[List[Dict[str, Optional[str]]]] = None,
    policies: Optional[Dict] = None,
) -> Tuple[List[Dict[str, Optional[str]]], List[Dict[str, Optional[str]]]]:
    """Split recorded failures into (required, optional) buckets."""
    recorded = SOURCE_FAILURES if failures is None else failures
    required: List[Dict[str, Optional[str]]] = []
    optional: List[Dict[str, Optional[str]]] = []
    for entry in recorded:
        bucket = required if is_source_required(entry.get("service"), policies) else optional
        bucket.append(entry)
    return required, optional


def assert_no_source_failures(
    failures: Optional[List[Dict[str, Optional[str]]]] = None,
    policies: Optional[Dict] = None,
) -> List[Dict[str, Optional[str]]]:
    """Refuse to write outputs when a required source failed; return optional failures."""
    required, optional = split_source_failures(failures, policies)

    if required:
        details = "; ".join(f"{item['url']} ({item['reason']})" for item in required)
        raise SourceUnavailableError(
            f"{len(required)} required source(s) could not be read, refusing to write outputs: {details}"
        )

    if len(optional) > MAX_OPTIONAL_SOURCE_FAILURES:
        details = "; ".join(f"{item['url']} ({item['reason']})" for item in optional)
        raise SourceUnavailableError(
            f"{len(optional)} optional source(s) could not be read, more than the "
            f"{MAX_OPTIONAL_SOURCE_FAILURES} this run tolerates: {details}"
        )

    for item in optional:
        logger.warning(
            "Optional source unavailable, keeping its previous output: %s (%s)",
            item.get("service") or item["url"],
            item["reason"],
        )

    return optional


def write_unavailable_sources_report(failures: List[Dict[str, Optional[str]]]) -> None:
    """Publish optional-source failures for the validator and the job summary."""
    destination = os.environ.get("DNSB_UNAVAILABLE_SOURCES")
    if not destination:
        return
    path = Path(destination)
    try:
        atomic_write_text(path, json.dumps(failures, indent=2, sort_keys=True) + "\n")
    except OSError as e:
        logger.warning("Could not write unavailable-source report to %s: %s", path, e)


def protect_retained_outputs(
    optional_failures: List[Dict[str, Optional[str]]],
) -> Set[str]:
    """Keep the last good output of every optional source that failed this run.

    A published file is only replaced when its source is read successfully. When
    an optional source cannot be read, its previous file stays on disk *and* is
    exempted from ``prune_stale_outputs`` — otherwise a one-day outage deletes a
    feed that subscribers are still pointed at. Returns the protected service ids
    and records the outage for the validator and the job summary.
    """
    protected: Set[str] = set()
    for failure in optional_failures:
        service_id = failure.get("service")
        if service_id:
            protected.add(service_id)
    PRUNE_PROTECTED_SERVICES.update(protected)
    if optional_failures:
        write_unavailable_sources_report(optional_failures)
    return protected


def build_run_summary(
    profile_summaries: Optional[Dict[str, Dict]] = None,
    failures: Optional[List[Dict[str, Optional[str]]]] = None,
    skipped: Optional[List[str]] = None,
    status: str = "ok",
    error: Optional[str] = None,
) -> Dict:
    """Build the machine-readable per-source report for this run.

    The workflow turns this into a job summary and, on failure, into the body of
    the tracking issue, so it records every source that was written (with its
    entry count), every source that could not be read, and every source dropped
    for falling below its entry floor.
    """
    sources: Dict[str, Dict] = {}

    for summary in (profile_summaries or {}).values():
        for stat in summary.get("service_stats") or []:
            service_id = str(stat.get("service"))
            entries = int(stat.get("domains") or 0)
            row = sources.get(service_id)
            if row is None:
                sources[service_id] = {
                    "service": service_id,
                    "group": stat.get("group"),
                    "status": "ok",
                    "entries": entries,
                }
            elif entries > int(row.get("entries") or 0):
                row["entries"] = entries

    skipped_ids = set(skipped or ())
    for service_id in skipped_ids:
        row = sources.setdefault(
            service_id,
            {"service": service_id, "group": None, "status": "skipped", "entries": 0},
        )
        row["status"] = "skipped"
        row["reason"] = "dropped below its min_entries floor"

    for entry in failures or []:
        name = entry.get("service") or entry.get("url") or "unknown"
        row = sources.setdefault(
            str(name),
            {"service": str(name), "group": None, "status": "failed", "entries": None},
        )
        if row["status"] == "skipped":
            # A floor failure is a skip, not an unreadable feed.
            row["url"] = entry.get("url")
            continue
        row["status"] = "failed"
        row["reason"] = entry.get("reason")
        row["url"] = entry.get("url")

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "status": status,
        "error": error,
        "sources": sorted(sources.values(), key=lambda item: str(item["service"])),
    }


def write_run_summary(payload: Dict) -> None:
    """Write the run report to ``$DNSB_RUN_SUMMARY`` for the CI summary step."""
    destination = os.environ.get("DNSB_RUN_SUMMARY")
    if not destination:
        return
    path = Path(destination)
    try:
        atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    except OSError as e:
        logger.warning("Could not write run summary to %s: %s", path, e)


# Client errors that a retry can still fix: a timeout or a rate limit.
RETRYABLE_CLIENT_STATUSES = frozenset({408, 429})


def permanent_http_status(exc: requests.exceptions.RequestException) -> Optional[int]:
    """Return the HTTP status when retrying the request cannot help, else None.

    Any 4xx answer except a request timeout (408) or a rate limit (429) is a
    permanent failure: the upstream answered and will keep answering the same
    way, so burning the retry budget only delays the failure.
    """
    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)
    if isinstance(status, int) and 400 <= status < 500 and status not in RETRYABLE_CLIENT_STATUSES:
        return status
    return None


def fetch_with_retry(
    url: str,
    is_json: bool = False,
    timeout: int = REQUEST_TIMEOUT,
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict] = None,
) -> Optional[any]:
    """
    Fetch URL with retry logic.
    
    Args:
        url: URL to fetch
        is_json: Whether to parse as JSON
        timeout: Request timeout in seconds
        headers: Extra request headers (e.g. an Auth-Key); never logged
        json_body: When given, POST this JSON body instead of a GET
        
    Returns:
        Response text/JSON or None on failure
    """
    import time
    
    for attempt in range(MAX_RETRIES):
        try:
            logger.debug(f"Fetching {url} (attempt {attempt + 1}/{MAX_RETRIES})")
            if json_body is not None:
                resp = requests.post(url, json=json_body, headers=headers, timeout=timeout)
            elif headers:
                resp = requests.get(url, headers=headers, timeout=timeout)
            else:
                resp = requests.get(url, timeout=timeout)
            resp.raise_for_status()
            
            if is_json:
                return resp.json()
            return resp.text
            
        except requests.exceptions.RequestException as e:
            permanent_status = permanent_http_status(e)
            if permanent_status is not None:
                logger.error(
                    f"Permanent HTTP {permanent_status} for {url}: {e} (not retrying)"
                )
                record_source_failure(url, str(e))
                return None

            logger.warning(f"Attempt {attempt + 1} failed for {url}: {e}")
            if attempt < MAX_RETRIES - 1:
                time.sleep(RETRY_DELAY)
            else:
                logger.error(f"Failed to fetch {url} after {MAX_RETRIES} attempts")
                record_source_failure(url, str(e))
                return None
    
    return None


def fetch_text(url: str) -> Optional[str]:
    """Fetch text content from URL."""
    return fetch_with_retry(url, is_json=False)


def fetch_json(url: str) -> Optional[any]:
    """Fetch JSON content from URL."""
    return fetch_with_retry(url, is_json=True)


def fetch_json_with_curl(
    url: str,
    user_agent: Optional[str] = None,
    gzipped: bool = False,
) -> Optional[any]:
    """
    Fetch JSON via curl.

    This is used as a fallback for endpoints such as PhishTank where Python
    requests can fail on the final signed CDN redirect while curl succeeds.
    """
    cmd = ["curl", "-fsSL"]
    if user_agent:
        cmd.extend(["-A", user_agent])
    cmd.append(url)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            check=True,
        )
        payload = result.stdout
        if gzipped:
            payload = gzip.decompress(payload)
        return json.loads(payload.decode("utf-8"))
    except subprocess.CalledProcessError as e:
        stderr = e.stderr.strip() if e.stderr else str(e)
        logger.error(f"curl failed for {url}: {stderr}")
        record_source_failure(url, stderr)
    except gzip.BadGzipFile as e:
        logger.error(f"Invalid gzip returned by curl for {url}: {e}")
        record_source_failure(url, f"invalid gzip: {e}")
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON returned by curl for {url}: {e}")
        record_source_failure(url, f"invalid json: {e}")

    return None


def fetch_binary(url: str, timeout: int = 120) -> Optional[bytes]:
    """Fetch binary content from URL."""
    import time
    
    for attempt in range(MAX_RETRIES):
        try:
            logger.debug(f"Fetching binary {url} (attempt {attempt + 1}/{MAX_RETRIES})")
            resp = requests.get(url, timeout=timeout)
            resp.raise_for_status()
            return resp.content
            
        except requests.exceptions.RequestException as e:
            logger.warning(f"Attempt {attempt + 1} failed for {url}: {e}")
            if attempt < MAX_RETRIES - 1:
                time.sleep(RETRY_DELAY)
            else:
                logger.error(f"Failed to fetch binary {url} after {MAX_RETRIES} attempts")
                record_source_failure(url, str(e))
                return None
    
    return None


# -----------------------------
def read_retained_service_file(profile: Dict, path: Path) -> Optional[Tuple[Set[str], bool]]:
    """Read the domains one retained (last-known-good) file still serves.

    A category aggregate is a coverage claim about the union of its per-source
    files. When an optional source failed this run, its published file is kept
    on disk — but the fetch never populated ``services_by_target``, so a
    category rebuilt from that table alone silently drops the retained feed's
    domains (95%+ of the phishing category when phishing_army was out), which
    both understates coverage and trips the drift gate. Reading the file the
    subscriber actually gets keeps the aggregate honest.

    The file's own header decides how it is parsed: the ``Format:`` line the
    generator itself wrote. ``preserve_subdomains`` is returned so the caller
    can OR it into the category flag — a retained exact-hostname file must not
    be collapsed into registrable domains by a non-preserving category.
    """
    if not path.exists():
        return None
    preserve_subdomains = False
    header_done = False
    domains: Set[str] = set()
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                if stripped[0] in "#;":
                    if not header_done:
                        lowered = stripped.lower()
                        if "format:" in lowered:
                            preserve_subdomains = "exact hostnames preserved" in lowered
                            header_done = True
                    continue
                # RPZ records end in "CNAME ."; hosts rules start "0.0.0.0 ".
                # Zone scaffolding ($TTL, SOA, NS) is neither: for an rpz profile
                # only "CNAME ." lines are records, never the fallback.
                if profile["format"] == "rpz":
                    if stripped.endswith(" CNAME ."):
                        name = stripped[: -len(" CNAME .")].strip().rstrip(".").lower()
                        if name.startswith("*."):
                            name = name[2:]
                        if name:
                            domains.add(name)
                elif stripped.startswith("0.0.0.0 "):
                    parts = stripped.split()
                    if len(parts) >= 2:
                        domains.add(parts[1].rstrip(".").lower())
                else:
                    domains.add(stripped.split()[0].rstrip(".").lower())
    except OSError as e:
        logger.warning("Could not read retained output %s: %s", path, e)
        return None
    if not domains:
        return None
    return domains, preserve_subdomains


def find_retained_service_file(profile: Dict, service_id: str) -> Optional[Tuple[str, Path]]:
    """Locate the last-good file one protected service still has on disk."""
    extension = profile["file_extension"]
    lists_dir = cast(Path, profile["lists_dir"])
    if not lists_dir.exists():
        return None
    for candidate in sorted(lists_dir.rglob(f"{service_id}{extension}")):
        if candidate.stem == service_id:
            return candidate.parent.name, candidate
    return None


def iter_profile_output_files(profile_name: str) -> List[Path]:
    """Return every generated file currently on disk for one output profile."""
    profile = get_output_profile(profile_name)
    lists_dir = cast(Path, profile["lists_dir"])
    categories_dir = cast(Path, profile["categories_dir"])
    recommended_dir = cast(Path, profile["recommended_dir"])
    pattern = f"*{profile['file_extension']}"
    paths: List[Path] = []
    paths.extend(lists_dir.rglob(pattern))
    paths.extend(categories_dir.glob(pattern))
    paths.extend(recommended_dir.glob(pattern))
    return paths


def prune_stale_outputs(profile_name: str, written_paths: Set[Path]) -> List[Path]:
    """Remove generated files from earlier runs that were not written this run.

    This replaces the old "delete everything, then write" behaviour: outputs are
    only removed once the replacement set has been written successfully.
    """
    written = {path.resolve() for path in written_paths}
    removed: List[Path] = []
    for path in iter_profile_output_files(profile_name):
        if path.resolve() in written:
            continue
        if path.stem in PRUNE_PROTECTED_SERVICES:
            logger.warning(
                "Keeping previous output for unavailable source %s: %s", path.stem, path
            )
            continue
        path.unlink()
        removed.append(path)
    return removed


def write_output_file(
    profile: Dict[str, object],
    path: Path,
    domains: Set[str],
    header: Optional[str],
    preserve_subdomains: bool,
    exclude_exact: Optional[Set[str]] = None,
) -> tuple:
    """Dispatch to the correct writer for one output profile."""
    if profile["format"] == "rpz":
        return write_rpz_file(
            path,
            domains,
            header,
            preserve_subdomains=preserve_subdomains,
            exclude_exact=exclude_exact,
        )

    return write_domain_file(
        path,
        domains,
        header,
        preserve_subdomains=preserve_subdomains,
        exclude_exact=exclude_exact,
    )


def get_raw_url(path: Path) -> str:
    """Return the raw GitHub URL for a repo-relative file path."""
    rel_path = path.as_posix()
    return f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/{rel_path}"


def get_quality_report_link(profile: Dict[str, object]) -> str:
    """Return the README-local link to the profile quality report."""
    return profile["quality_report_path"].relative_to(profile["base_dir"]).as_posix()


def get_bundle_group_labels(groups: List[str]) -> str:
    """Return a readable comma-separated category label list for a bundle."""
    labels = []
    for group in groups:
        meta = OUTPUT_CATEGORY_META.get(group, {"label": group.replace("_", " ").title()})
        labels.append(meta["label"])
    return ", ".join(labels)


def generate_recommended_bundles(
    profile_name: str,
    timestamp: str,
    category_domains: Dict[str, Set[str]],
    category_preserve_subdomains: Dict[str, bool],
    write_failures: Optional[List[str]] = None,
    policies: Optional[Dict] = None,
) -> List[Dict[str, object]]:
    """Generate recommended starter bundles for one output profile."""
    profile = get_output_profile(profile_name)
    bundle_stats: List[Dict[str, object]] = []
    bundles = profile.get("recommended_bundles", [])
    if not bundles:
        return bundle_stats

    extension = profile["file_extension"]
    comment_prefix = ";" if profile["format"] == "rpz" else "#"

    for bundle in bundles:
        configured_groups = list(bundle["groups"])
        selected_groups = [
            group for group in configured_groups if category_domains.get(group)
        ]
        # A configured category that produced no domains this run is only a
        # regression if the category is one the product already publishes. A
        # group with no source yet, or a bundle exercised over a partial tree,
        # has nothing to lose; a category that shipped last run and cannot be
        # rebuilt this run means every source behind it went away at once, and
        # the aggregate would silently narrow.
        previously_published = {
            path.stem for path in profile["categories_dir"].glob(f"*{extension}")
        }
        missing_groups = [
            group
            for group in configured_groups
            if group not in selected_groups and group in previously_published
        ]
        if missing_groups:
            # An aggregate is a promise about which categories it covers. The
            # union used to drop a missing category without a trace: the bundle
            # still published, its ``Included categories`` header was simply
            # shorter, and nothing in the run, the report or the README said an
            # entire category had gone missing. Subscribers of the most
            # advertised URLs in the repo lost that coverage with every check
            # green.
            #
            # Recording it as a write failure makes the caller refuse to publish
            # (the previous bundle stays on disk, and the prune that would have
            # deleted it is skipped), which is the same treatment the per-feed
            # drift and empty-source gates get. Deleting the stale category file
            # is how an operator retires a category for good.
            message = (
                f"{profile['recommended_dir'] / (bundle['bundle_id'] + extension)}: "
                f"categories published last run produced no domains: "
                f"{', '.join(missing_groups)}"
            )
            logger.error("%s", message)
            if write_failures is None:
                raise RuntimeError(message)
            write_failures.append(message)
            continue
        if not selected_groups:
            continue

        bundle_domains: Set[str] = set()
        for group in selected_groups:
            bundle_domains.update(category_domains[group])

        preserve_subdomains = bundle.get(
            "preserve_subdomains",
            any(category_preserve_subdomains.get(group, False) for group in selected_groups),
        )
        out_path = profile["recommended_dir"] / f"{bundle['bundle_id']}{extension}"
        format_line = format_output_label(profile["format"], preserve_subdomains)
        header = (
            f"{comment_prefix} {bundle['name']}\n"
            f"{comment_prefix} Generated: {timestamp}\n"
            f"{format_line}\n"
            f"{comment_prefix} Included categories: {', '.join(selected_groups)}\n"
            f"{comment_prefix} Original domains (before deduplication): {len(bundle_domains)}"
        )

        bundle_excluded: Set[str] = set()
        for group in selected_groups:
            bundle_excluded |= excluded_exact_for(policies, group, "")

        try:
            count, size_mb = write_output_file(
                profile,
                out_path,
                bundle_domains,
                header,
                preserve_subdomains=preserve_subdomains,
                exclude_exact=bundle_excluded,
            )
            logger.info("✓ %s — %d entries (%.2fMB)", out_path, count, size_mb)
        except ValueError as e:
            logger.warning("Skipped %s: %s", out_path, e)
            if write_failures is not None:
                write_failures.append(f"{out_path}: {e}")
            continue
        except Exception as e:
            logger.error("Error writing %s: %s", out_path, e)
            if write_failures is not None:
                write_failures.append(f"{out_path}: {e}")
            continue

        bundle_stats.append(
            {
                "bundle_id": bundle["bundle_id"],
                "name": bundle["name"],
                "best_for": bundle["best_for"],
                "description": bundle["description"],
                "groups": selected_groups,
                "domains": count,
                "path": out_path,
            }
        )

    return bundle_stats


def build_profile_readme(
    profile_name: str,
    timestamp: str,
    service_stats: List[Dict],
    category_stats: List[Dict],
    bundle_stats: List[Dict[str, object]],
) -> None:
    """Write the README for one generated output profile."""
    profile = get_output_profile(profile_name)
    base_dir = profile["base_dir"]
    readme_path = profile["readme_path"]
    # A profile whose every service is empty publishes an empty tree; the README
    # is still part of that tree, so its directory cannot depend on a list
    # having been written first.
    ensure_dir(readme_path.parent)
    count_label = "Root Domains" if profile_name == "services" else "Entries"
    lines = []

    lines.append(f"# {profile['title']}\n")
    lines.append(f"**Generated:** {timestamp}\n")
    lines.append(f"**Audience:** {profile['audience']}\n")
    lines.append(f"**False-Positive Risk:** {profile['risk']}\n")
    lines.append(profile["summary"] + "\n")

    lines.append("## Output Tiers\n")
    lines.append("- **[services](../services/README.md)** - home-safe, registrable-domain blocklists")
    lines.append("- **[security](../security/README.md)** - exact-host security blocklists")
    lines.append("- **[rpz](../rpz/README.md)** - Unbound-friendly RPZ policies")
    lines.append("- **[hardening](../hardening/README.md)** - DNSTwist-derived brand impersonation blocklists")
    lines.append("- **[active impersonation review](../hardening/active_impersonation/README.md)** - scored live-lookalike review reports\n")

    lines.append(f"## {profile['quick_start_title']}\n")
    lines.append(profile["quick_start_body"] + "\n")

    if bundle_stats:
        lines.append("## Recommended Entry Points\n")
        lines.append("Use these starter bundles if you want a fast, opinionated default instead of picking categories one by one.\n")
        lines.append(f"| Bundle | Best For | {count_label} | Includes | File | Raw URL |")
        lines.append("|--------|----------|---------|----------|------|---------|")
        for bundle in bundle_stats:
            rel_path = bundle["path"].relative_to(base_dir)
            raw_url = get_raw_url(bundle["path"])
            lines.append(
                f"| **{bundle['name']}** | {bundle['best_for']} | {bundle['domains']:,} | "
                f"{get_bundle_group_labels(bundle['groups'])} | "
                f"[{rel_path.name}]({rel_path.as_posix()}) | [Raw]({raw_url}) |"
            )
        lines.append("")

    lines.append("## Why Trust This Layer\n")
    lines.append("- Public Suffix List-aware domain normalization prevents bad roots like `co.uk` from leaking into generated outputs")
    lines.append("- Repo-local source policies remove noisy shared infrastructure and known false-positive patterns before lists are written")
    lines.append(f"- Validation reports are published at [{profile['quality_report_path'].name}]({get_quality_report_link(profile)}) and check syntax, exclusions, and count drift")
    lines.append("- Standard, exact-host, and RPZ outputs are generated from the same source graph so the repo stays internally consistent\n")

    lines.append("## Aggregated Categories\n")
    lines.append(profile["category_intro"] + "\n")
    lines.append(f"| Category | {count_label} | Sources | File | Raw URL |")
    lines.append("|----------|---------|---------|------|---------|")

    category_source_counts = defaultdict(int)
    for svc in service_stats:
        category_source_counts[svc["group"]] += 1

    for category in sorted(category_stats, key=lambda item: item["group"]):
        group = category["group"]
        meta = OUTPUT_CATEGORY_META.get(group, {"emoji": "📁", "label": group.replace("_", " ").title()})
        rel_path = category["path"].relative_to(base_dir)
        raw_url = get_raw_url(category["path"])
        lines.append(
            f"| [{meta['emoji']} {meta['label']}]({get_category_anchor(group)}) | {category['domains']:,} | "
            f"{category_source_counts[group]} | [{rel_path.name}]({rel_path.as_posix()}) | [Raw]({raw_url}) |"
        )

    lines.append("")
    lines.append("## Individual Sources\n")
    lines.append(profile["advanced_intro"] + "\n")

    services_by_category = defaultdict(list)
    for svc in sorted(service_stats, key=lambda item: (item["group"], item["name"])):
        services_by_category[svc["group"]].append(svc)

    for group in sorted(services_by_category.keys()):
        meta = OUTPUT_CATEGORY_META.get(group, {"label": group.replace("_", " ").title()})
        lines.append(f"### {meta['label']}\n")
        lines.append(f"| Source | {count_label} | File | Raw URL |")
        lines.append("|--------|---------|------|---------|")
        for svc in services_by_category[group]:
            rel_path = svc["path"].relative_to(base_dir)
            raw_url = get_raw_url(svc["path"])
            lines.append(
                f"| {svc['name']} | {svc['domains']:,} | "
                f"[{rel_path.name}]({rel_path.as_posix()}) | [Raw]({raw_url}) |"
            )
        lines.append("")

    lines.append("## Usage\n")
    lines.extend(profile["usage"])
    lines.append("")

    lines.append("## Format Details\n")
    for note in profile["format_notes"]:
        lines.append(f"- {note}")
    lines.append("")

    lines.append("## Data Sources\n")
    lines.append("- **[AdGuard](https://adguard.com/)** - service blocklists for social media, gaming, streaming, and more")
    lines.append("- **[Phishing Army](https://phishing.army/)** - active phishing domains")
    lines.append("- **[OpenPhish](https://openphish.com/)** - phishing URLs converted to exact hosts")
    lines.append("- **[PhishTank](https://phishtank.org/)** - verified phishing URLs converted to exact hosts")
    lines.append("- **[ThreatFox](https://threatfox.abuse.ch/)** - malware indicators from abuse.ch")
    lines.append("- **[URLhaus](https://urlhaus.abuse.ch/)** - malware distribution URLs converted to exact hosts")
    lines.append("- **[The Block List Project](https://github.com/blocklistproject/Lists)** - curated category feeds for abuse, crypto, drugs, piracy, redirects, smart TV, torrent, tracking, vaping, and more")
    lines.append("- **[HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists)** - dynamic DNS, badware hoster, fake-domain, DNS-bypass, and URL-shortener feeds")
    lines.append("- **[UKLANS cache-domains](https://github.com/uklans/cache-domains)** - gaming CDN/cache hostnames")
    lines.append("- **[StevenBlack](https://github.com/StevenBlack/hosts)** and **[Chad Mayfield](https://github.com/chadmayfield/my-pihole-blocklists)** - adult-content feeds\n")

    lines.append("## Notes\n")
    lines.append("- Start with the recommended bundles if you want the fewest decisions")
    lines.append("- Move to aggregated categories when you want control without going fully source-by-source")
    lines.append("- Whitelist when needed and watch your resolver logs after major changes")
    lines.append("- Exact-host security and RPZ layers are more aggressive than the standard services layer")
    lines.append("- Source feeds change over time, so entry counts will drift\n")

    atomic_write_text(readme_path, "\n".join(lines))
    logger.info("README written to %s", readme_path)


def excluded_exact_for(policies: Optional[Dict], group: str, service_id: str) -> Set[str]:
    """Return the exact names that this output must never publish."""
    if not policies:
        return set()
    effective = get_effective_policy(policies, group, service_id)
    return {str(value).lower().strip(".") for value in effective.get("exclude_exact", []) if value}


def generate_profile_outputs(
    profile_name: str,
    services_by_target: Dict[str, Dict],
    timestamp: str,
    policies: Optional[Dict] = None,
) -> Dict[str, object]:
    """Generate files and README for one output profile.

    ``policies`` carries the per-service ``exclude_exact`` / ``exclude_suffix``
    sets that are applied to the *published* names. Omitting it does not fail —
    it silently writes an unfiltered tree, which is how the excluded apex
    reached a published list on 2026-12-08. ``main()`` passes the loaded
    policies; ``tests/test_published_exclusion.py`` fails if a call site stops
    doing so.
    """
    profile = get_output_profile(profile_name)

    logger.info("Writing %s outputs...", profile_name)
    written_paths: Set[Path] = set()
    write_failures: List[str] = []
    service_stats = []
    category_domains = defaultdict(set)
    category_preserve_subdomains = defaultdict(bool)
    curated_ids = curated_service_ids()

    for service_id, svc_data in services_by_target.items():
        if not should_include_in_profile(service_id, svc_data, profile):
            continue

        group = svc_data["group"]
        name = svc_data["name"]
        domains = svc_data["domains"]
        preserve_subdomains = preserve_subdomains_for_profile(service_id, svc_data, profile)
        extension = profile["file_extension"]
        format_line = format_output_label(profile["format"], preserve_subdomains)
        comment_prefix = ";" if profile["format"] == "rpz" else "#"
        out_path = profile["lists_dir"] / group / f"{service_id}{extension}"
        # Provenance: the upstream each service's domains were actually fetched
        # from, scrubbed, so the file a subscriber downloads can name its source.
        source_urls = sorted(svc_data.get("source_urls") or ())
        # Curated-only means this repo is the whole origin of the file's domains.
        # A curated service that a feed also fed is a fed service: it earns no
        # exemption, or an upstream that stopped answering would publish its
        # file with no attribution and no failure.
        curated_only = service_id in curated_ids and not svc_data.get("fed_domains")
        if not source_urls and not curated_only:
            # A fetched service that cannot say where it came from publishes an
            # unattributable list, which is the thing `Source:` exists to prevent.
            # Refuse it loudly instead of quietly writing a file whose provenance
            # a subscriber can never recover.
            write_failures.append(
                f"{out_path}: service records no upstream - publish a `Source:` line "
                f"(add it to the ingest path) or curate the service in custom_domains.json"
            )
            continue
        source_lines = format_source_lines(source_urls, comment_prefix)
        header = (
            f"{comment_prefix} {name}\n"
            f"{comment_prefix} Category: {group}\n"
            f"{comment_prefix} Generated: {timestamp}\n"
            f"{format_line}\n"
            f"{source_lines}"
            f"{comment_prefix} Original domains (before deduplication): {len(domains)}"
        )

        try:
            count, size_mb = write_output_file(
                profile,
                out_path,
                domains,
                header,
                preserve_subdomains=preserve_subdomains,
                exclude_exact=excluded_exact_for(policies, group, service_id),
            )
            logger.info("✓ %s — %d entries (%.2fMB)", out_path, count, size_mb)
        except ValueError as e:
            logger.warning("Skipped %s: %s", out_path, e)
            write_failures.append(f"{out_path}: {e}")
            continue
        except Exception as e:
            logger.error("Error writing %s: %s", out_path, e)
            write_failures.append(f"{out_path}: {e}")
            continue

        service_stats.append(
            {
                "group": group,
                "service": service_id,
                "name": name,
                "domains": count,
                "path": out_path,
            }
        )
        written_paths.add(out_path)
        category_domains[group].update(domains)
        category_preserve_subdomains[group] = (
            category_preserve_subdomains[group] or preserve_subdomains
        )

    # An optional source that failed this run kept its last-good file on disk
    # (protect_retained_outputs), but the failed fetch never populated its
    # entry above — so an aggregate rebuilt from the fetch table alone would
    # drop the retained feed's domains from the category, the profile README
    # and the per-category source counts. The aggregate is a coverage claim
    # about the files subscribers actually get, so merge the retained bytes
    # back in and keep the source's row in the README (#171).
    for service_id in sorted(PRUNE_PROTECTED_SERVICES):
        found = find_retained_service_file(profile, service_id)
        if not found:
            continue
        retained_group, retained_path = found
        parsed = read_retained_service_file(profile, retained_path)
        if not parsed:
            continue
        retained_domains, retained_preserve = parsed
        category_domains[retained_group].update(retained_domains)
        category_preserve_subdomains[retained_group] = (
            category_preserve_subdomains[retained_group] or retained_preserve
        )
        service_stats.append(
            {
                "group": retained_group,
                "service": service_id,
                "name": humanize_service_name(service_id),
                "domains": len(retained_domains),
                "path": retained_path,
            }
        )
        logger.info(
            "✓ %s — %d entries (retained, source unavailable this run)",
            retained_path,
            len(retained_domains),
        )

    logger.info("Writing %s category files...", profile_name)
    category_stats = []
    extension = profile["file_extension"]
    comment_prefix = ";" if profile["format"] == "rpz" else "#"

    for group, domains in sorted(category_domains.items()):
        preserve_subdomains = category_preserve_subdomains[group]
        out_path = profile["categories_dir"] / f"{group}{extension}"
        format_line = format_output_label(profile["format"], preserve_subdomains)
        header = (
            f"{comment_prefix} {group.replace('_', ' ').title()} Blocklist\n"
            f"{comment_prefix} Generated: {timestamp}\n"
            f"{format_line}\n"
            f"{comment_prefix} Original domains (before deduplication): {len(domains)}"
        )

        try:
            count, size_mb = write_output_file(
                profile,
                out_path,
                domains,
                header,
                preserve_subdomains=preserve_subdomains,
                exclude_exact=excluded_exact_for(policies, group, ""),
            )
            logger.info("✓ %s — %d entries (%.2fMB)", out_path, count, size_mb)
        except ValueError as e:
            logger.warning("Skipped %s: %s", out_path, e)
            write_failures.append(f"{out_path}: {e}")
            continue
        except Exception as e:
            logger.error("Error writing %s: %s", out_path, e)
            write_failures.append(f"{out_path}: {e}")
            continue

        category_stats.append({"group": group, "domains": count, "path": out_path})
        written_paths.add(out_path)

    bundle_stats = generate_recommended_bundles(
        profile_name,
        timestamp,
        category_domains,
        category_preserve_subdomains,
        write_failures=write_failures,
        policies=policies,
    )
    for bundle in bundle_stats:
        written_paths.add(cast(Path, bundle["path"]))

    build_profile_readme(profile_name, timestamp, service_stats, category_stats, bundle_stats)

    if write_failures:
        details = "; ".join(write_failures)
        raise RuntimeError(
            f"{len(write_failures)} {profile_name} output file(s) failed to write, "
            f"refusing to prune stale outputs: {details}"
        )

    removed = prune_stale_outputs(profile_name, written_paths)
    for stale_path in removed:
        logger.info("Removed stale output %s", stale_path)

    return {
        "service_stats": service_stats,
        "category_stats": category_stats,
        "bundle_stats": bundle_stats,
        "total_entries": sum(item["domains"] for item in category_stats),
    }


# -----------------------------
# Main Logic
# -----------------------------
def collect_phishing_army(fetch_text_fn, tag_failure_fn):
    """Fetch and merge every Phishing Army part.

    Returns ``(domains, answered_urls)``; a part that fails to fetch is tagged
    as a source failure and simply absent from the answered set, so a single
    dead part degrades the list instead of emptying it.
    """
    domains = set()
    answered = []
    for part_url in PHISHING_ARMY_URLS:
        part_text = fetch_text_fn(part_url)
        if part_text:
            domains.update(extract_domains_from_adblock(part_text))
            answered.append(part_url)
        else:
            logger.error(f"Failed to fetch Phishing Army part: {part_url}")
            tag_failure_fn(part_url, "phishing_army")
    return domains, answered


def main():
    """Main execution function."""
    print("=" * 70)
    print("THREAT INTELLIGENCE BLOCKLIST GENERATOR")
    print("=" * 70)

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Dictionary to collect domains by target service/platform
    # Key: service name (e.g., "facebook", "tiktok", "emotet")
    # Value: {"group": category, "name": display_name, "domains": set()}
    services_by_target = defaultdict(make_service_record)
    
    # Load custom domains from JSON file
    custom_domains = load_custom_domains()
    source_policies = load_source_policies()
    
    # -----------------------------
    # ADGUARD SERVICES (social, gaming, streaming, etc.)
    # -----------------------------
    logger.info("Fetching AdGuard services...")
    adguard_data = fetch_json(ADGUARD_URL)
    
    if adguard_data is None:
        logger.error("Failed to fetch AdGuard data")
    else:
        if isinstance(adguard_data, dict) and "blocked_services" in adguard_data:
            adguard_services = adguard_data["blocked_services"]
        elif isinstance(adguard_data, list):
            adguard_services = adguard_data
        else:
            logger.error("Unexpected AdGuard JSON structure")
            adguard_services = []

        for svc in adguard_services:
            rules = svc.get("rules", [])
            if not rules:
                continue
            
            group = svc.get("group", "misc").lower()
            service_id = svc.get("id", "unknown").lower()
            service_name = svc.get("name", service_id)

            domains = set()
            for rule in rules:
                d = rule.strip().lstrip("|").rstrip("^").lstrip("*.").lower()
                if is_valid_domain(d):
                    domains.add(d)

            if not domains:
                continue

            # Store by target service name
            services_by_target[service_id]["group"] = group
            services_by_target[service_id]["name"] = service_name
            services_by_target[service_id]["domains"].update(domains)
            record_source_url(services_by_target, service_id, ADGUARD_URL)
        
        logger.info(f"Processed {len(services_by_target)} AdGuard services")

    # -----------------------------
    # PHISHING FEEDS (per-source + aggregated)
    # -----------------------------
    logger.info("Fetching UKLANS cache-domains gaming feeds...")
    uklans_data = fetch_json(UKLANS_CACHE_DOMAINS_URL)

    if not uklans_data or not isinstance(uklans_data, dict):
        logger.error("Failed to fetch UKLANS cache-domains metadata")
    else:
        cache_domains = uklans_data.get("cache_domains", [])
        imported_sources = 0
        imported_domains = 0

        for entry in cache_domains:
            if not isinstance(entry, dict):
                continue

            source_name = str(entry.get("name", "")).strip().lower()
            if not source_name or source_name in UKLANS_SKIP_SERVICES:
                continue

            domain_files = entry.get("domain_files", [])
            if not isinstance(domain_files, list) or not domain_files:
                continue

            source_domains = set()
            for domain_file in domain_files:
                domain_file = str(domain_file).strip()
                if not domain_file:
                    continue

                file_url = f"{UKLANS_RAW_BASE_URL}{quote(domain_file)}"
                file_text = fetch_text(file_url)
                if not file_text:
                    logger.warning(f"Failed to fetch UKLANS file: {domain_file}")
                    continue

                source_domains.update(extract_domains_from_uklans_file(file_text))

            if not source_domains:
                logger.warning(f"No valid domains found for UKLANS source '{source_name}'")
                continue

            target = get_uklans_target(source_name, str(entry.get("description", "")).strip())
            service_id = target["service_id"]

            services_by_target[service_id]["group"] = target["group"]
            if not services_by_target[service_id]["name"]:
                services_by_target[service_id]["name"] = target["name"]
            services_by_target[service_id]["domains"].update(source_domains)
            record_source_url(services_by_target, service_id, file_url)

            imported_sources += 1
            imported_domains += len(source_domains)
            logger.info(
                f"UKLANS {source_name}: added {len(source_domains)} domains into {service_id}"
            )

        logger.info(
            f"Processed {imported_sources} UKLANS gaming sources ({imported_domains} raw domains)"
        )

    # -----------------------------
    # PHISHING FEEDS (per-source + aggregated)
    # -----------------------------
    logger.info("Fetching phishing feeds...")
    
    # Phishing Army — upstream split the ACTIVE set into two parts
    # (phishing-domains-ACTIVE1.adblock / phishing-domains-ACTIVE2.adblock,
    # listed in phishing-domains-ACTIVE.manifest.adblock). Both must be merged:
    # part 2 carries a real share of the set (56,390 of 393,418 rules at the time
    # of the move), so reading only part 1 would silently drop it.
    pa_domains, pa_answered = collect_phishing_army(fetch_text, tag_source_failure)
    if pa_domains:
        services_by_target["phishing_army"]["group"] = "phishing"
        services_by_target["phishing_army"]["name"] = "Phishing Army"
        services_by_target["phishing_army"]["domains"].update(pa_domains)
        # Record every part that answered, so the published header names each
        # upstream file the domains actually came from.
        for part_url in pa_answered:
            record_source_url(services_by_target, "phishing_army", part_url)
        logger.info(
            f"Phishing Army: {len(pa_domains)} domains from "
            f"{len(pa_answered)}/{len(PHISHING_ARMY_URLS)} part(s)"
        )
    else:
        logger.error("Failed to fetch Phishing Army data from every part")

    # OpenPhish
    openphish_text = fetch_text(OPENPHISH_URL)
    if openphish_text:
        op_domains = extract_domains_from_openphish(openphish_text)
        services_by_target["openphish"]["group"] = "phishing"
        services_by_target["openphish"]["name"] = "OpenPhish"
        services_by_target["openphish"]["domains"].update(op_domains)
        record_source_url(services_by_target, "openphish", OPENPHISH_URL)
        logger.info(f"OpenPhish: {len(op_domains)} domains")
    else:
        logger.error("Failed to fetch OpenPhish data")
        tag_source_failure(OPENPHISH_URL, "openphish")

    # PhishTank
    phishtank_source = PHISHTANK_URL
    phishtank_json = fetch_json(PHISHTANK_URL)
    if phishtank_json is None:
        logger.info("Retrying PhishTank with curl gzip fallback...")
        phishtank_source = PHISHTANK_GZ_URL
        phishtank_json = fetch_json_with_curl(
            PHISHTANK_GZ_URL,
            user_agent=PHISHTANK_USER_AGENT,
            gzipped=True,
        )
    if phishtank_json:
        pt_domains = extract_domains_from_phishtank(phishtank_json)
        services_by_target["phishtank"]["group"] = "phishing"
        services_by_target["phishtank"]["name"] = "PhishTank"
        services_by_target["phishtank"]["domains"].update(pt_domains)
        record_source_url(services_by_target, "phishtank", phishtank_source)
        clear_source_failure(PHISHTANK_URL)
        logger.info(f"PhishTank: {len(pt_domains)} domains")
    else:
        logger.error("Failed to fetch PhishTank data")
        record_phishtank_outage()

    # -----------------------------
    # MALWARE FEEDS (per-source + aggregated)
    # -----------------------------
    logger.info("Fetching malware feeds...")

    abusech_key = get_abusech_auth_key()
    if not abusech_key:
        logger.error(
            f"{ABUSECH_AUTH_KEY_ENV} is not set: ThreatFox and URLhaus keep their "
            "previous output. Get a free key at https://auth.abuse.ch/"
        )

    # ThreatFox - keep as single aggregated source
    if abusech_key:
        threatfox_data = fetch_with_retry(
            THREATFOX_API_URL,
            is_json=True,
            headers={"Auth-Key": abusech_key},
            json_body={"query": "get_iocs", "days": THREATFOX_API_DAYS},
        )
    else:
        threatfox_data = None
        attribute_source_failure(
            THREATFOX_API_URL, "threatfox", f"{ABUSECH_AUTH_KEY_ENV} is not set"
        )
    if threatfox_data:
        all_threatfox_domains = extract_domains_from_threatfox(threatfox_data)
        services_by_target["threatfox"]["group"] = "malware"
        services_by_target["threatfox"]["name"] = "ThreatFox"
        services_by_target["threatfox"]["domains"].update(all_threatfox_domains)
        record_source_url(services_by_target, "threatfox", THREATFOX_API_URL)
        logger.info(f"ThreatFox: {len(all_threatfox_domains)} domains")
    elif abusech_key:
        logger.error("Failed to fetch ThreatFox data")
        tag_source_failure(THREATFOX_API_URL, "threatfox")

    # URLhaus - malware distribution. The URL carries the key in its path; every
    # place it is recorded or logged redacts it.
    urlhaus_url = URLHAUS_EXPORT_URL_TEMPLATE.format(auth_key=abusech_key or REDACTED)
    if abusech_key:
        urlhaus_csv = fetch_text(urlhaus_url)
    else:
        urlhaus_csv = None
        attribute_source_failure(urlhaus_url, "urlhaus", f"{ABUSECH_AUTH_KEY_ENV} is not set")
    if urlhaus_csv:
        ingest_urlhaus(urlhaus_csv, services_by_target)
        record_source_url(services_by_target, "urlhaus", urlhaus_url)
    elif abusech_key:
        logger.error("Failed to fetch URLhaus data")
        tag_source_failure(urlhaus_url, "urlhaus")

    # SSL Blacklist - certificate/IP intelligence rather than hostname domains
    logger.info(
        "Skipping SSLBL for services output: upstream export is certificate/IP-oriented, not a DNS domain hosts feed"
    )

    # Curated category feeds
    logger.info("Fetching curated category feeds...")
    curated_feeds = (
        {
            "service_id": "shadowwhisperer_dating",
            "group": "dating",
            "name": "ShadowWhisperer Dating",
            "url": SHADOWWHISPERER_DATING_URL,
            "extractor": extract_domains_from_plain_list,
            "split_into_services": True,
        },
        {
            "service_id": "blp_abuse",
            "group": "abuse",
            "name": "Block List Project Abuse",
            "url": BLOCKLISTPROJECT_ABUSE_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_crypto",
            "group": "crypto",
            "name": "Block List Project Crypto",
            "url": BLOCKLISTPROJECT_CRYPTO_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_drugs",
            "group": "drugs",
            "name": "Block List Project Drugs",
            "url": BLOCKLISTPROJECT_DRUGS_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_piracy",
            "group": "piracy",
            "name": "Block List Project Piracy",
            "url": BLOCKLISTPROJECT_PIRACY_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_redirect",
            "group": "redirect",
            "name": "Block List Project Redirect",
            "url": BLOCKLISTPROJECT_REDIRECT_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_scam",
            "group": "scam",
            "name": "Block List Project Scam",
            "url": BLOCKLISTPROJECT_SCAM_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_smart_tv",
            "group": "smart_tv",
            "name": "Block List Project Smart TV",
            "url": BLOCKLISTPROJECT_SMART_TV_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_fraud",
            "group": "scam",
            "name": "Block List Project Fraud",
            "url": BLOCKLISTPROJECT_FRAUD_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_ransomware",
            "group": "malware",
            "name": "Block List Project Ransomware",
            "url": BLOCKLISTPROJECT_RANSOMWARE_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_torrent",
            "group": "torrent",
            "name": "Block List Project Torrent",
            "url": BLOCKLISTPROJECT_TORRENT_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_tracking",
            "group": "tracking",
            "name": "Block List Project Tracking",
            "url": BLOCKLISTPROJECT_TRACKING_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "blp_vaping",
            "group": "vaping",
            "name": "Block List Project Vaping",
            "url": BLOCKLISTPROJECT_VAPING_URL,
            "extractor": extract_domains_from_hosts_file,
        },
        {
            "service_id": "hagezi_doh_vpn_proxy_bypass",
            "group": "dns_bypass",
            "name": "HaGeZi DoH VPN Proxy Bypass",
            "url": HAGEZI_DOH_VPN_PROXY_BYPASS_URL,
            "extractor": extract_domains_from_plain_list,
        },
        {
            "service_id": "hagezi_dyndns",
            "group": "dynamic_dns",
            "name": "HaGeZi Dynamic DNS",
            "url": HAGEZI_DYNDNS_URL,
            "extractor": extract_domains_from_plain_list,
        },
        {
            "service_id": "hagezi_hoster",
            "group": "badware_hoster",
            "name": "HaGeZi Badware Hoster",
            "url": HAGEZI_HOSTER_URL,
            "extractor": extract_domains_from_plain_list,
        },
        {
            "service_id": "hagezi_fake",
            "group": "scam",
            "name": "HaGeZi Fake",
            "url": HAGEZI_FAKE_URL,
            "extractor": extract_domains_from_plain_list,
        },
        {
            "service_id": "hagezi_urlshortener",
            "group": "url_shortener",
            "name": "HaGeZi URL Shortener",
            "url": HAGEZI_URLSHORTENER_URL,
            "extractor": extract_domains_from_plain_list,
        },
    )

    for feed in curated_feeds:
        feed_text = fetch_text(feed["url"])
        if not feed_text:
            logger.error(f"Failed to fetch {feed['name']} data")
            continue

        feed_domains = feed["extractor"](feed_text)
        if not feed_domains:
            logger.warning(f"{feed['name']}: no valid domains extracted")
            continue

        if feed.get("split_into_services"):
            added_domains = add_shadowwhisperer_dating_domains(
                services_by_target, feed_domains, source_url=feed["url"]
            )
            logger.info(
                "%s: expanded %d raw domains into dating service files",
                feed["name"],
                added_domains,
            )
            continue

        service_id = feed["service_id"]
        services_by_target[service_id]["group"] = feed["group"]
        services_by_target[service_id]["name"] = feed["name"]
        services_by_target[service_id]["domains"].update(feed_domains)
        record_source_url(services_by_target, service_id, feed["url"])
        logger.info(f"{feed['name']}: {len(feed_domains)} domains")

    # -----------------------------
    # BUILD DOMAIN INDEX FOR DEDUPLICATION
    # -----------------------------
    logger.info("Building domain index for deduplication...")
    existing_domains = build_existing_domains_index(services_by_target)
    logger.info(f"Indexed {len(existing_domains)} domains from non-adult services")
    
    # -----------------------------
    # ADULT CONTENT (per-source + aggregated)
    # -----------------------------
    logger.info("Fetching adult content feeds (selective)...")

    # StevenBlack
    sb_text = fetch_text(STEVENBLACK_PORN_URL)
    if sb_text:
        sb_adult = extract_domains_from_hosts_file(sb_text)
        # Clean out domains already in other services
        sb_adult = clean_adult_content(sb_adult, existing_domains)
        services_by_target["stevenblack_porn"]["group"] = "adult"
        services_by_target["stevenblack_porn"]["name"] = "StevenBlack Porn"
        services_by_target["stevenblack_porn"]["domains"].update(sb_adult)
        record_source_url(services_by_target, "stevenblack_porn", STEVENBLACK_PORN_URL)
        logger.info(f"StevenBlack: {len(sb_adult)} domains (after deduplication)")
    else:
        logger.error("Failed to fetch StevenBlack data")

    # Chad Mayfield
    cm_text = fetch_text(CHADMAYFIELD_PORN_URL)
    if cm_text:
        cm_adult = extract_domains_from_plain_list(cm_text)
        # Clean out domains already in other services
        cm_adult = clean_adult_content(cm_adult, existing_domains)
        services_by_target["chadmayfield_porn"]["group"] = "adult"
        services_by_target["chadmayfield_porn"]["name"] = "Chad Mayfield Porn"
        services_by_target["chadmayfield_porn"]["domains"].update(cm_adult)
        record_source_url(services_by_target, "chadmayfield_porn", CHADMAYFIELD_PORN_URL)
        logger.info(f"Chad Mayfield: {len(cm_adult)} domains (after deduplication)")
    else:
        logger.error("Failed to fetch Chad Mayfield data")

    # UT1 optional (commented by default due to massive size)
    # logger.info("Fetching UT1 Adult tarball (this may take a while)...")
    # ut1_content = fetch_binary(UT1_ADULT_URL, timeout=120)
    # if ut1_content:
    #     ut1_domains = extract_domains_from_ut1_tarball(ut1_content)
    #     ut1_domains = clean_adult_content(ut1_domains, existing_domains)
    #     services_by_target["ut1_adult"]["group"] = "adult"
    #     services_by_target["ut1_adult"]["name"] = "UT1 Adult"
    #     services_by_target["ut1_adult"]["domains"].update(ut1_domains)
    #     logger.info(f"UT1: {len(ut1_domains)} domains (after deduplication)")

    # -----------------------------
    # APPLY CUSTOM DOMAINS
    # -----------------------------
    logger.info("Applying custom domain additions...")
    apply_custom_domains(services_by_target, custom_domains)

    # -----------------------------
    # APPLY SOURCE POLICIES
    # -----------------------------
    logger.info("Applying source policies...")
    apply_source_policies(services_by_target, source_policies)

    # -----------------------------
    # REFUSE GATE/ERROR PAGES
    # -----------------------------
    # A 200 response that carries a gate or error page parses into a handful of
    # entries. Any source below its min_entries floor is reported as failed here
    # so its previous list survives and a required source stops the run.
    logger.info("Checking per-source entry floors...")
    below_floor = enforce_min_entries(services_by_target, source_policies)
    if below_floor:
        logger.warning(
            "Dropped %d source(s) below their min_entries floor: %s",
            len(below_floor),
            ", ".join(sorted(below_floor)),
        )

    # -----------------------------
    # GENERATE ALL OUTPUT TIERS
    # -----------------------------
    # Refuse to touch the published tree if a required upstream could not be read
    # (the old flow deleted every generated file first, so one dead feed wiped good
    # lists before validation ever saw them). Optional feeds may miss a run: their
    # last good file is kept and reported instead of being pruned.
    optional_failures = assert_no_source_failures(policies=source_policies)
    protect_retained_outputs(optional_failures)

    profile_summaries = {}
    for profile_name in OUTPUT_PROFILES:
        profile_summaries[profile_name] = generate_profile_outputs(
            profile_name,
            services_by_target,
            timestamp,
            policies=source_policies,
        )

    write_run_summary(build_run_summary(profile_summaries, SOURCE_FAILURES, below_floor))

    print("\n" + "=" * 70)
    print("✅ UPDATE COMPLETE!")
    print("=" * 70)
    for profile_name, summary in profile_summaries.items():
        print(
            f"{profile_name}: {len(summary['service_stats'])} sources, "
            f"{len(summary['category_stats'])} categories, "
            f"{summary['total_entries']:,} entries"
        )
    print("=" * 70)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logger.info("\nOperation cancelled by user")
    except Exception as e:
        logger.exception(f"Fatal error: {e}")
        # The workflow's alarm step reads this report to name the failing
        # sources; without it a dead run is just a red row in the run history.
        write_run_summary(
            build_run_summary(failures=SOURCE_FAILURES, status="failed", error=str(e))
        )
        raise
