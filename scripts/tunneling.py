#!/usr/bin/env python3
"""
Generate per-provider tunneling lists:
  - VPN providers
  - Proxy providers
  - Aggregated all.txt
Sources:
  - az0 vpn_ip public hostname.txt
  - az0 proxy.txt
  - Cisco Umbrella top domains
"""

import os
import requests
from pathlib import Path

import re
import csv
from io import StringIO, BytesIO
import zipfile
import os
from datetime import datetime, timezone

# === Configuration ===
TUNNELING_DIR = Path("tunneling")

#: The repository that publishes these lists. The README's Raw column is a promise
#: to a reader, so it may not fall back to a template placeholder when the build runs
#: outside GitHub Actions (which is how the committed README is produced).
REPO = "nextgridit-team/DNS_Blocking"

# Create subdirectories for proxy and vpn
PROXY_DIR = TUNNELING_DIR / "proxy"
VPN_DIR = TUNNELING_DIR / "vpn"

# === Sources ===
AZ0_VPN = "https://az0-vpnip-public.oooninja.com/hostname.txt"
AZ0_PROXY = "https://raw.githubusercontent.com/az0/vpn_ip/main/data/input/hostname_only/proxy.txt"
UMBRELLA_TOP_DOMAINS = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"

# === Filters ===
EXCLUDE_KEYWORDS = ["aws-proxy", "gcp-proxy", "internal-proxy"]
PROXY_KEYWORDS = ["proxy", "prox", "tunnel", "socks"]
VPN_KEYWORDS = ["vpn", "wireguard", "expressvpn", "nordvpn", "privatevpn", "surfshark", "hide", "securevpn"]

# === Helpers ===
def get_provider(domain: str) -> str:
    """Extract provider name from domain"""
    parts = domain.split(".")
    provider_candidate = parts[-2] if len(parts) >= 2 else parts[0]
    return re.sub(r"[^a-z0-9]", "", provider_candidate.lower())

def domain_matches_keywords(domain: str, keywords: list[str]) -> bool:
    """Check if a domain contains at least one of the given keywords and no excluded ones"""
    domain_lower = domain.lower()
    if not any(k in domain_lower for k in keywords):
        return False
    if any(exclude in domain_lower for exclude in EXCLUDE_KEYWORDS):
        return False
    return True

def domain_lines(text: str) -> list[str]:
    """The domains in a published list body: no blanks, no `#` comment lines.

    The upstream lists carry category and timestamp headers (`# Type: proxy_list`,
    `# Updated 2026-12-14T00:21:36Z`). Treating a header as a domain made
    `get_provider()` mint a provider out of it (`typeproxylist`) and advertised a
    header-only file as a list of one entry, so the header is dropped here, at the
    only boundary where upstream text enters the generator.
    """
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]

def fetch_list(url: str) -> list[str]:
    """Download a simple text list and return only the domains it carries."""
    print(f"Fetching: {url}")
    resp = requests.get(url, timeout=60)
    resp.raise_for_status()
    return domain_lines(resp.text)

def parse_umbrella_csv(csv_text: str) -> tuple[set[str], set[str]]:
    """Split Umbrella top-domain rows into (proxy-like, vpn-like) domains."""
    reader = csv.reader(StringIO(csv_text))
    umbrella_proxies = set()
    umbrella_vpns = set()

    for row in reader:
        if len(row) > 1:
            domain = row[1].strip().lower()
            # Check separately
            if domain_matches_keywords(domain, PROXY_KEYWORDS):
                umbrella_proxies.add(domain)
            elif domain_matches_keywords(domain, VPN_KEYWORDS):
                umbrella_vpns.add(domain)

    return umbrella_proxies, umbrella_vpns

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


def write_per_provider(domains: set[str], prefix: str, output_dir: Path) -> None:
    """Write per-provider lists to the specified directory.

    A provider that is no longer produced leaves its old file behind. Removing every
    such file would be a policy change with a subscriber-visible blast radius (over
    5,000 published lists disappear at once), so only the files that carry no domain at
    all are removed here: those are upstream headers that used to be parsed as domains
    (`# Type: proxy_list` → `proxy_typeproxylist`) plus the dated snapshots that
    accumulated from them. A list that still holds domains is left for its owner to
    retire; see the follow-up issue.
    """
    providers = {}
    for domain in domains:
        provider = get_provider(domain)
        providers.setdefault(provider, set()).add(domain)

    written = set()
    for provider, items in providers.items():
        filename = output_dir / f"{prefix}_{provider}.txt"
        atomic_write_text(filename, "".join(f"{d}\n" for d in sorted(items)))
        written.add(filename.name)
        print(f"Wrote {len(items):>4} domains to {filename.relative_to(TUNNELING_DIR)}")

    stale = sorted(
        p
        for p in output_dir.glob(f"{prefix}_*.txt")
        if p.name not in written and not domain_lines(p.read_text(encoding="utf-8"))
    )
    for path in stale:
        path.unlink()
    if stale:
        names = ", ".join(p.name for p in stale[:5])
        more = "" if len(stale) <= 5 else f", … (+{len(stale) - 5} more)"
        print(f"Removed {len(stale)} header-only {prefix} list(s): {names}{more}")

def write_aggregated(path: Path, domains: set[str]) -> None:
    """Write one sorted aggregate list."""
    atomic_write_text(path, "".join(f"{d}\n" for d in sorted(domains)))

def build_readme_section(timestamp: str) -> str:
    """Build the generated tunneling section for the README."""
    # Get repository info from environment
    repo = os.environ.get('GITHUB_REPOSITORY') or REPO

    # Links are written from README.md, which lives inside TUNNELING_DIR: a link that
    # repeats that directory name resolves to tunneling/tunneling/… and 404s.
    table_rows = []
    for f in sorted(TUNNELING_DIR.glob("*.txt")):
        name = f.stem
        entry_count = len(domain_lines(f.read_text(encoding="utf-8")))
        raw_url = f"https://raw.githubusercontent.com/{repo}/main/{TUNNELING_DIR}/{f.name}"
        table_rows.append(
            f"| {name} | {entry_count} | [{f.name}]({f.name}) | [Raw]({raw_url}) |"
        )

    # Add per-provider files from subdirectories
    for subdir in [PROXY_DIR, VPN_DIR]:
        for f in sorted(subdir.glob("*.txt")):
            name = f.stem
            entry_count = len(domain_lines(f.read_text(encoding="utf-8")))
            rel_path = f.relative_to(TUNNELING_DIR)
            raw_url = f"https://raw.githubusercontent.com/{repo}/main/{TUNNELING_DIR}/{rel_path}"
            table_rows.append(
                f"| {name} | {entry_count} | [{f.name}]({rel_path}) | [Raw]({raw_url}) |"
            )

    return f"""<!-- START:tunneling -->
*(auto-generated section — do not edit manually)*

Generated: {timestamp}

| List | Entries | File | Raw URL |
|------|----------|------|---------|
{chr(10).join(table_rows)}
<!-- END:tunneling -->"""

def update_readme(timestamp: str) -> None:
    """Update the generated tunneling section in tunneling/README.md."""
    new_section = build_readme_section(timestamp)

    readme_path = Path("tunneling/README.md")
    section_start = "<!-- START:tunneling -->"
    section_end = "<!-- END:tunneling -->"

    if readme_path.exists():
        content = readme_path.read_text(encoding="utf-8")

        # Check if the section markers exist
        if section_start in content and section_end in content:
            updated = re.sub(
                f"{re.escape(section_start)}.*?{re.escape(section_end)}",
                new_section,
                content,
                flags=re.DOTALL
            )
        else:
            # Section markers don't exist, append to end
            updated = content.rstrip() + "\n\n" + new_section + "\n"

        atomic_write_text(readme_path, updated)
        print("✅ Updated tunneling section in README.md")
    else:
        # Create new README.md with header and section
        initial_content = f"""# Tunneling Lists

This directory contains curated lists of VPN and proxy provider domains.

## Structure

- `proxies.txt` - Aggregated list of all proxy domains
- `vpns.txt` - Aggregated list of all VPN domains
- `proxy/` - Per-provider proxy domain lists
- `vpn/` - Per-provider VPN domain lists

## Lists

{new_section}
"""
        atomic_write_text(readme_path, initial_content)
        print("✅ Created new README.md with tunneling section")

def main() -> None:
    """Fetch the sources, write the lists and refresh the README section."""
    TUNNELING_DIR.mkdir(exist_ok=True)
    PROXY_DIR.mkdir(exist_ok=True)
    VPN_DIR.mkdir(exist_ok=True)

    # === Fetch Sources ===

    # 1. VPN list
    vpn_domains = set(fetch_list(AZ0_VPN))
    print(f"Fetched {len(vpn_domains)} VPN domains from az0.")

    # 2. Proxy list
    proxy_domains = set(fetch_list(AZ0_PROXY))
    print(f"Fetched {len(proxy_domains)} proxy domains from az0.")

    # 3. Umbrella filtering for proxies
    print("Fetching Umbrella top domains...")
    resp = requests.get(UMBRELLA_TOP_DOMAINS, timeout=120)
    resp.raise_for_status()

    with zipfile.ZipFile(BytesIO(resp.content)) as z:
        csv_files = z.namelist()
        if not csv_files:
            raise ValueError("No CSV found in Umbrella zip")
        with z.open(csv_files[0]) as f:
            umbrella_proxies, umbrella_vpns = parse_umbrella_csv(f.read().decode())

    print(f"Umbrella matched {len(umbrella_proxies)} proxy-like domains.")
    print(f"Umbrella matched {len(umbrella_vpns)} vpn-like domains.")

    # === Combine sources ===
    all_proxies = proxy_domains | set(umbrella_proxies)
    all_vpns = vpn_domains | set(umbrella_vpns)
    print(f"Total {len(all_proxies)} proxy domains, {len(all_vpns)} VPN domains.")

    # === Write output ===
    # Per-provider lists in subdirectories
    write_per_provider(all_proxies, "proxy", PROXY_DIR)
    write_per_provider(all_vpns, "vpn", VPN_DIR)

    # === Aggregated lists ===
    all_proxy_file = TUNNELING_DIR / "proxies.txt"
    all_vpn_file = TUNNELING_DIR / "vpns.txt"

    write_aggregated(all_proxy_file, all_proxies)
    write_aggregated(all_vpn_file, all_vpns)

    print(f"Aggregated {len(all_proxies)} proxies → {all_proxy_file}")
    print(f"Aggregated {len(all_vpns)} VPNs → {all_vpn_file}")

    print("✅ Completed tunneling list generation.")

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    update_readme(timestamp)


if __name__ == "__main__":
    main()
