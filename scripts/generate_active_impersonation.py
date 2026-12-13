#!/usr/bin/env python3
"""Generate active impersonation review reports from hardening lookalike lists."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import logging
import os
import re
import shutil
import socket
import ssl
import sys
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import AbstractContextManager, nullcontext
from dataclasses import asdict, dataclass
from difflib import SequenceMatcher
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

import requests
import urllib3
from requests import Response
from requests.exceptions import RequestException
from urllib3.exceptions import InsecureRequestWarning

import build_resolver
import generate_twisted


warnings.filterwarnings(
    "ignore",
    message="urllib3 v2 only supports OpenSSL 1.1.1+",
)

LOGGER = logging.getLogger("active_impersonation")

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/122.0.0.0 Safari/537.36"
)
DEFAULT_MAX_WORKERS = 10
DEFAULT_TARGET_JOBS = 2
DEFAULT_CONNECT_TIMEOUT = 3.0
DEFAULT_READ_TIMEOUT = 5.0
DEFAULT_MAX_RESPONSE_BYTES = 262144
BASELINE_RETRY_MULTIPLIER = 2.0
PROGRESS_LOG_INTERVAL = 50

ACTIVE_REPORT_DIR = generate_twisted.HARDENING_DIR / "active_impersonation"
ACTIVE_REPORT_JSON = ACTIVE_REPORT_DIR / "report.json"
ACTIVE_REPORT_TSV = ACTIVE_REPORT_DIR / "results.tsv"
ACTIVE_REPORT_README = ACTIVE_REPORT_DIR / "README.md"
HOSTS_PREFIX = "0.0.0.0 "
MAX_NOTE_LENGTH = 400
HIGH_MATCH_THRESHOLD = 6
MEDIUM_MATCH_THRESHOLD = 3
ACTIONABLE_BLOCKLIST_STATUSES = {"HIGH_MATCH"}
REVIEW_QUEUE_STATUSES = {"MEDIUM_MATCH"}
ACTIONABLE_CATEGORY_NAME = "active_impersonation"
REVIEW_QUEUE_DIRNAME = "review_queue"
REVIEW_QUEUE_HOSTS_REL = Path(REVIEW_QUEUE_DIRNAME) / "review_candidates.txt"
REVIEW_QUEUE_RPZ_REL = Path(REVIEW_QUEUE_DIRNAME) / "review_candidates.rpz"
PROMOTION_RULE = (
    "A visible finding is promoted to the blocklists only when its status is HIGH_MATCH "
    f"(score >= {HIGH_MATCH_THRESHOLD}) and it does not canonical-redirect to the real brand. "
    f"MEDIUM_MATCH findings (score >= {MEDIUM_MATCH_THRESHOLD}) are written to the analyst review "
    "queue instead of the blocklists."
)
PROMOTION_STATUS_PROMOTED = "promoted"
PROMOTION_STATUS_NONE = "no_promotions"
PROMOTION_STATUS_NO_VISIBLE = "no_visible_results"


@dataclass(frozen=True)
class Fingerprint:
    domain: str
    ip: str = "N/A"
    banner: str = "Hidden"
    issuer: str = "N/A"
    scheme: str = "N/A"
    final_url: str = ""
    redirect_host: str = "N/A"
    title: str = ""
    text_preview: str = ""
    content_hash: str = ""
    http_status: str = "N/A"
    reachable: bool = False
    error: str = ""


@dataclass(frozen=True)
class AuditResult:
    service_id: str
    target_name: str
    domain: str
    status: str
    score: int
    matched_seed: str
    matched_redirect_host: str
    ip: str
    issuer: str
    banner: str
    scheme: str
    http_status: str
    redirect_host: str
    title_similarity: str
    content_similarity: str
    note: str = ""


def empty_status_counts() -> Dict[str, int]:
    """Return a zeroed status-count mapping."""
    return {
        "HIGH_MATCH": 0,
        "MEDIUM_MATCH": 0,
        "LOW_MATCH": 0,
        "INCONCLUSIVE": 0,
        "OFFLINE": 0,
        "ERROR": 0,
    }


class VisibleTextParser(HTMLParser):
    """Extract visible text while skipping scripts and styles."""

    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._chunks: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag in {"script", "style", "noscript"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        return " ".join(self._chunks)


def configure_logging(verbose: bool) -> None:
    """Configure CLI logging."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    urllib3.disable_warnings(InsecureRequestWarning)


def normalize_domain(domain: str) -> str:
    """Normalize any bare hostname or URL-like input into a lowercase hostname."""
    return generate_twisted.normalize_domain(domain)


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Generate active impersonation review reports from hardening lists."
    )
    parser.add_argument("--config", default=str(generate_twisted.CONFIG_PATH), help="Path to hardening target config")
    parser.add_argument("--target", action="append", default=[], help="Limit auditing to one or more service_ids")
    parser.add_argument("--output-dir", default=str(ACTIVE_REPORT_DIR), help="Directory to write the report artifacts")
    parser.add_argument(
        "--max-workers",
        type=int,
        default=None,
        help=f"Maximum concurrent probes (default: {DEFAULT_MAX_WORKERS})",
    )
    parser.add_argument(
        "--target-jobs",
        type=int,
        default=None,
        help=f"Maximum concurrent target audits (default: {DEFAULT_TARGET_JOBS})",
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=None,
        help=f"Socket connect timeout in seconds (default: {DEFAULT_CONNECT_TIMEOUT})",
    )
    parser.add_argument(
        "--read-timeout",
        type=float,
        default=None,
        help=f"HTTP read timeout in seconds (default: {DEFAULT_READ_TIMEOUT})",
    )
    parser.add_argument(
        "--max-response-bytes",
        type=int,
        default=None,
        help=f"Maximum response body bytes to inspect per probe (default: {DEFAULT_MAX_RESPONSE_BYTES})",
    )
    parser.add_argument(
        "--max-domains-per-target",
        type=int,
        help="Optionally cap the number of candidate domains audited per target",
    )
    parser.add_argument(
        "--nameservers",
        default=None,
        help=(
            "Comma-separated build resolver addresses (host[:port]) used for every lookup. "
            "Defaults to ACTIVE_IMPERSONATION_NAMESERVERS, then DNSTWIST_NAMESERVERS"
        ),
    )
    parser.add_argument(
        "--reuse-report",
        default=None,
        help=(
            "Re-render the artifacts from an existing report.json instead of probing upstreams "
            "(no network access; the recorded generated_at timestamp is preserved)"
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging for baseline and probe failures",
    )
    return parser.parse_args()


def resolve_selected_targets(cli_targets: Sequence[str]) -> set[str]:
    """Resolve selected targets from CLI or environment."""
    values = list(cli_targets)
    if not values:
        env_value = os.environ.get("ACTIVE_IMPERSONATION_TARGETS", "")
        if env_value.strip():
            values = [item.strip() for item in env_value.split(",")]
    return {value.strip().lower() for value in values if value.strip()}


def resolve_nameservers(cli_value: Optional[str]) -> Optional[str]:
    """Resolve the build resolver list from CLI or environment.

    ``ACTIVE_IMPERSONATION_NAMESERVERS`` wins so this job can be pointed at a
    different resolver than DNSTwist; otherwise the DNSTwist setting is reused.
    """
    for value in (
        cli_value,
        os.environ.get("ACTIVE_IMPERSONATION_NAMESERVERS", ""),
        os.environ.get("DNSTWIST_NAMESERVERS", ""),
    ):
        if value and value.strip():
            return value.strip()
    return None


def resolve_max_domains_per_target(cli_value: Optional[int]) -> Optional[int]:
    """Resolve an optional per-target candidate cap from CLI or environment."""
    if cli_value is not None:
        if cli_value < 1:
            raise ValueError("--max-domains-per-target must be at least 1")
        return cli_value

    env_value = os.environ.get("ACTIVE_IMPERSONATION_MAX_CANDIDATES", "").strip()
    if not env_value:
        return None

    try:
        value = int(env_value)
        if value < 1:
            raise ValueError
        return value
    except ValueError as exc:
        raise ValueError("ACTIVE_IMPERSONATION_MAX_CANDIDATES must be a positive integer") from exc


def resolve_positive_int(
    cli_value: Optional[int],
    env_name: str,
    default: int,
) -> int:
    """Resolve a positive integer from CLI, env, or default."""
    if cli_value is not None:
        if cli_value < 1:
            raise ValueError(f"{env_name} must be at least 1")
        return cli_value

    env_value = os.environ.get(env_name, "").strip()
    if not env_value:
        return default

    try:
        value = int(env_value)
        if value < 1:
            raise ValueError
        return value
    except ValueError as exc:
        raise ValueError(f"{env_name} must be a positive integer") from exc


def resolve_positive_float(
    cli_value: Optional[float],
    env_name: str,
    default: float,
) -> float:
    """Resolve a positive float from CLI, env, or default."""
    if cli_value is not None:
        if cli_value <= 0:
            raise ValueError(f"{env_name} must be greater than 0")
        return cli_value

    env_value = os.environ.get(env_name, "").strip()
    if not env_value:
        return default

    try:
        value = float(env_value)
        if value <= 0:
            raise ValueError
        return value
    except ValueError as exc:
        raise ValueError(f"{env_name} must be a positive number") from exc


def normalize_whitespace(value: str) -> str:
    """Collapse repeated whitespace into single spaces."""
    return " ".join(value.split())


def shorten_note(value: str, limit: int = MAX_NOTE_LENGTH) -> str:
    """Keep report notes readable and bounded in size."""
    cleaned = normalize_whitespace(value)
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3].rstrip() + "..."


def resolve_ip(domain: str) -> str:
    """Resolve a hostname to a comma-separated list of unique IP addresses."""
    try:
        addrinfo = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise RuntimeError(f"DNS resolution failed: {exc}") from exc

    seen: List[str] = []
    for entry in addrinfo:
        ip_address = entry[4][0]
        if ip_address not in seen:
            seen.append(ip_address)

    if not seen:
        raise RuntimeError("DNS resolution returned no addresses")

    return ",".join(seen)


def response_encoding(response: Response) -> str:
    """Choose a charset for a response whose body was already streamed.

    ``response.apparent_encoding`` reads ``response.content``, which raises
    ``RuntimeError: The content for this response was already consumed`` once
    ``iter_content`` has drained a ``stream=True`` response. Servers that send a
    non-text Content-Type (or none at all) leave ``response.encoding`` as None,
    so the old fallback turned an ordinary page into a crashed probe and the
    target was silently skipped for the run.
    """
    if response.encoding:
        return response.encoding

    content_type = response.headers.get("Content-Type", "")
    match = re.search(r"charset=([\w.:-]+)", content_type, flags=re.IGNORECASE)
    if match:
        return match.group(1)

    return "utf-8"


def request_url(
    domain: str,
    scheme: str,
    connect_timeout: float,
    read_timeout: float,
    max_response_bytes: int,
) -> Tuple[Response, str]:
    """Request one scheme for a host and return the response plus a capped text body."""
    headers = {"User-Agent": DEFAULT_USER_AGENT}
    response = requests.get(
        f"{scheme}://{domain}",
        headers=headers,
        timeout=(connect_timeout, read_timeout),
        verify=False if scheme == "https" else True,
        allow_redirects=True,
        stream=True,
    )

    try:
        chunks: List[bytes] = []
        total = 0
        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue
            remaining = max_response_bytes - total
            if remaining <= 0:
                break
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                total += remaining
                break
            chunks.append(chunk)
            total += len(chunk)

        payload = b"".join(chunks)
        return response, payload.decode(response_encoding(response), errors="ignore")
    except Exception:
        response.close()
        raise


def extract_title(html: str) -> str:
    """Extract the HTML title element from a page."""
    match = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return normalize_whitespace(unescape(match.group(1)))


def extract_visible_text(html: str, limit: int = 4000) -> str:
    """Extract visible text from a page for content similarity checks."""
    stripped = re.sub(r"<!--.*?-->", " ", html, flags=re.DOTALL)
    parser = VisibleTextParser()
    parser.feed(stripped)
    parser.close()
    text = normalize_whitespace(unescape(parser.get_text()))
    return text[:limit]


def build_content_hash(text: str) -> str:
    """Return a short hash of visible text content."""
    if not text:
        return ""
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:16]


def similarity_ratio(left: str, right: str) -> float:
    """Compute a stable similarity ratio for two strings."""
    if not left or not right:
        return 0.0
    return SequenceMatcher(None, left, right).ratio()


def fetch_certificate_issuer(domain: str, connect_timeout: float) -> str:
    """Fetch the TLS issuer common name for a hostname, if available."""
    context = ssl._create_unverified_context()

    with socket.create_connection((domain, 443), timeout=connect_timeout) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as tls_sock:
            certificate = tls_sock.getpeercert()

    issuer_parts = []
    common_name = ""
    for rdn in certificate.get("issuer", ()):
        for key, value in rdn:
            issuer_parts.append(f"{key}={value}")
            if key == "commonName":
                common_name = value

    if common_name:
        return common_name
    if issuer_parts:
        return ", ".join(issuer_parts)
    return "Unknown"


def get_fingerprint(
    domain: str,
    connect_timeout: float,
    read_timeout: float,
    max_response_bytes: int,
) -> Fingerprint:
    """Collect a lightweight infrastructure/content fingerprint for one domain."""
    ip_address = "N/A"
    errors: List[str] = []

    try:
        ip_address = resolve_ip(domain)
    except RuntimeError as exc:
        return Fingerprint(domain=domain, error=str(exc))

    for scheme in ("https", "http"):
        response: Optional[Response] = None
        try:
            response, html = request_url(
                domain,
                scheme,
                connect_timeout,
                read_timeout,
                max_response_bytes,
            )
            banner = response.headers.get("Server", "Hidden")
            title = extract_title(html)
            text_preview = extract_visible_text(html)
            final_url = response.url
            redirect_host = normalize_domain(urlparse(final_url).hostname or domain) or domain
            issuer = "N/A"
            if scheme == "https":
                try:
                    issuer = fetch_certificate_issuer(domain, connect_timeout)
                except OSError as exc:
                    LOGGER.debug("Certificate lookup failed for %s: %s", domain, exc)
                    errors.append(f"certificate lookup failed: {exc}")

            return Fingerprint(
                domain=domain,
                ip=ip_address,
                banner=banner,
                issuer=issuer,
                scheme=scheme,
                final_url=final_url,
                redirect_host=redirect_host,
                title=title,
                text_preview=text_preview,
                content_hash=build_content_hash(text_preview),
                http_status=str(response.status_code),
                reachable=True,
                error=shorten_note("; ".join(errors)),
            )
        except RequestException as exc:
            LOGGER.debug("%s probe failed for %s: %s", scheme.upper(), domain, exc)
            errors.append(shorten_note(f"{scheme} probe failed: {exc}"))
        except Exception as exc:  # pragma: no cover - defensive safety net
            LOGGER.debug("%s probe crashed for %s: %s", scheme.upper(), domain, exc)
            errors.append(shorten_note(f"{scheme} probe crashed: {exc}"))
        finally:
            if response is not None:
                response.close()

    return Fingerprint(
        domain=domain,
        ip=ip_address,
        reachable=False,
        error=shorten_note("; ".join(errors)) if errors else "No successful probe",
    )


def get_baseline_fingerprint(
    domain: str,
    connect_timeout: float,
    read_timeout: float,
    max_response_bytes: int,
) -> Fingerprint:
    """Collect a baseline fingerprint, retrying once with softer timeouts if needed."""
    fingerprint = get_fingerprint(domain, connect_timeout, read_timeout, max_response_bytes)
    if fingerprint.reachable:
        return fingerprint

    error_text = fingerprint.error.lower()
    if "timed out" not in error_text and "timeout" not in error_text:
        return fingerprint

    retry_connect_timeout = max(connect_timeout, connect_timeout * BASELINE_RETRY_MULTIPLIER)
    retry_read_timeout = max(read_timeout, read_timeout * BASELINE_RETRY_MULTIPLIER)
    LOGGER.info(
        "Retrying slow baseline %s with connect timeout %.1fs and read timeout %.1fs",
        domain,
        retry_connect_timeout,
        retry_read_timeout,
    )
    return get_fingerprint(
        domain,
        retry_connect_timeout,
        retry_read_timeout,
        max_response_bytes,
    )


def classify_domain(
    current: Fingerprint,
    baseline: Fingerprint,
    service_id: str,
    target_name: str,
) -> AuditResult:
    """Classify one current fingerprint against one baseline fingerprint."""
    if not current.reachable:
        return AuditResult(
            service_id=service_id,
            target_name=target_name,
            domain=current.domain,
            status="OFFLINE",
            score=0,
            matched_seed=baseline.domain,
            matched_redirect_host=baseline.redirect_host,
            ip=current.ip,
            issuer="N/A",
            banner="N/A",
            scheme="N/A",
            http_status="N/A",
            redirect_host="N/A",
            title_similarity="0.00",
            content_similarity="0.00",
            note=current.error,
        )

    score = 0
    notes: List[str] = []
    title_ratio = similarity_ratio(current.title, baseline.title)
    content_ratio = similarity_ratio(current.text_preview, baseline.text_preview)
    baseline_hosts = {
        normalize_domain(baseline.domain),
        normalize_domain(baseline.redirect_host),
    }
    baseline_hosts.discard("")
    baseline_hosts.discard("n/a")

    if baseline.banner != "Hidden" and current.banner != "Hidden":
        if current.banner == baseline.banner:
            score += 1
    else:
        notes.append("server banner unavailable")

    if baseline.issuer != "N/A" and current.issuer != "N/A":
        if current.issuer == baseline.issuer:
            score += 1
    else:
        notes.append("certificate issuer unavailable")

    if normalize_domain(current.redirect_host) in baseline_hosts:
        score += 2
        notes.append(f"redirects to baseline host {current.redirect_host}")
    elif current.redirect_host != current.domain:
        notes.append(f"redirects to {current.redirect_host}")

    if title_ratio >= 0.9:
        score += 2
    elif title_ratio >= 0.75:
        score += 1

    if content_ratio >= 0.9:
        score += 3
    elif content_ratio >= 0.75:
        score += 2
    elif content_ratio >= 0.6:
        score += 1

    if current.content_hash and baseline.content_hash and current.content_hash == baseline.content_hash:
        score += 2
        notes.append("content hash matches baseline")

    if baseline.scheme != "N/A" and current.scheme != baseline.scheme:
        notes.append(f"served over {current.scheme} instead of {baseline.scheme}")

    if not current.title:
        notes.append("page title unavailable")
    if not current.text_preview:
        notes.append("visible text unavailable")

    if score >= HIGH_MATCH_THRESHOLD:
        status = "HIGH_MATCH"
    elif score >= MEDIUM_MATCH_THRESHOLD:
        status = "MEDIUM_MATCH"
    elif score >= 1:
        status = "LOW_MATCH"
    else:
        status = "INCONCLUSIVE"

    return AuditResult(
        service_id=service_id,
        target_name=target_name,
        domain=current.domain,
        status=status,
        score=score,
        matched_seed=baseline.domain,
        matched_redirect_host=baseline.redirect_host,
        ip=current.ip,
        issuer=current.issuer,
        banner=current.banner,
        scheme=current.scheme,
        http_status=current.http_status,
        redirect_host=current.redirect_host,
        title_similarity=f"{title_ratio:.2f}",
        content_similarity=f"{content_ratio:.2f}",
        note=shorten_note("; ".join(notes)),
    )


def choose_best_result(
    current: Fingerprint,
    baselines: Sequence[Fingerprint],
    service_id: str,
    target_name: str,
) -> AuditResult:
    """Classify a domain against all baselines and keep the best match."""
    classified = [classify_domain(current, baseline, service_id, target_name) for baseline in baselines]
    return max(
        classified,
        key=lambda item: (
            item.score,
            float(item.content_similarity),
            float(item.title_similarity),
            item.matched_seed,
        ),
    )


def audit_domain(
    domain: str,
    baselines: Sequence[Fingerprint],
    service_id: str,
    target_name: str,
    connect_timeout: float,
    read_timeout: float,
    max_response_bytes: int,
) -> AuditResult:
    """Audit one candidate domain safely so one failure does not stop the target."""
    try:
        current = get_fingerprint(domain, connect_timeout, read_timeout, max_response_bytes)
        return choose_best_result(current, baselines, service_id, target_name)
    except Exception as exc:  # pragma: no cover - defensive safety net
        LOGGER.exception("Unexpected audit failure for %s", domain)
        baseline = baselines[0]
        return AuditResult(
            service_id=service_id,
            target_name=target_name,
            domain=domain,
            status="ERROR",
            score=0,
            matched_seed=baseline.domain,
            matched_redirect_host=baseline.redirect_host,
            ip="N/A",
            issuer="N/A",
            banner="N/A",
            scheme="N/A",
            http_status="N/A",
            redirect_host="N/A",
            title_similarity="0.00",
            content_similarity="0.00",
            note=shorten_note(str(exc)),
        )


def read_hosts_domains(path: Path) -> List[str]:
    """Read exact hostnames from a generated hosts-format file."""
    domains: List[str] = []
    seen = set()

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith(HOSTS_PREFIX):
            continue

        domain = normalize_domain(line[len(HOSTS_PREFIX):].strip())
        if not domain or domain in seen:
            continue

        seen.add(domain)
        domains.append(domain)

    return domains


def candidate_similarity(domain: str, seed_domains: Sequence[str]) -> float:
    """Compute a cheap lexical similarity score for candidate prioritization."""
    return max((similarity_ratio(domain, seed) for seed in seed_domains), default=0.0)


def limit_candidate_domains(
    domains: Iterable[str],
    seed_domains: Sequence[str],
    max_domains: Optional[int],
) -> List[str]:
    """Optionally cap candidate domains while keeping the most similar ones first."""
    unique = sorted({normalize_domain(domain) for domain in domains if normalize_domain(domain)})
    if max_domains is None or len(unique) <= max_domains:
        return unique

    ranked = sorted(
        unique,
        key=lambda domain: (-candidate_similarity(domain, seed_domains), domain),
    )
    return ranked[:max_domains]


def count_statuses(results: Sequence[AuditResult]) -> Dict[str, int]:
    """Count statuses across a list of results."""
    counts: Dict[str, int] = empty_status_counts()
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1
    return counts


def is_canonical_brand_redirect(result: AuditResult) -> bool:
    """Return True when a candidate only redirects to the real brand host."""
    redirect_host = normalize_domain(result.redirect_host)
    domain = normalize_domain(result.domain)
    if not redirect_host or redirect_host in {"n/a", domain}:
        return False

    baseline_hosts = {
        normalize_domain(result.matched_seed),
        normalize_domain(result.matched_redirect_host),
    }
    baseline_hosts.discard("")
    baseline_hosts.discard("n/a")
    return redirect_host in baseline_hosts


def partition_visible_results(results: Sequence[AuditResult]) -> Tuple[List[AuditResult], List[AuditResult]]:
    """Split results into visible findings and filtered canonical redirects."""
    visible: List[AuditResult] = []
    filtered_redirects: List[AuditResult] = []
    for result in results:
        if is_canonical_brand_redirect(result):
            filtered_redirects.append(result)
        else:
            visible.append(result)
    return visible, filtered_redirects


def select_domains_by_status(results: Sequence[AuditResult], statuses: Iterable[str]) -> List[str]:
    """Select sorted domains from visible results whose status is in ``statuses``."""
    wanted = set(statuses)
    return sorted({result.domain for result in results if result.status in wanted})


def select_blocklist_domains(results: Sequence[AuditResult]) -> List[str]:
    """Select conservative blocklist domains from visible review results."""
    return select_domains_by_status(results, ACTIONABLE_BLOCKLIST_STATUSES)


def select_review_queue_domains(results: Sequence[AuditResult]) -> List[str]:
    """Select domains that need analyst review but are not promoted to the blocklists."""
    return select_domains_by_status(results, REVIEW_QUEUE_STATUSES)


def build_promotion_summary(
    status_counts: Dict[str, int],
    visible_count: int,
    blocklist_count: int,
    review_queue_count: int,
) -> Dict[str, object]:
    """Describe whether this run promoted blocklist entries and, if not, why."""
    summary: Dict[str, object] = {
        "rule": PROMOTION_RULE,
        "high_match_threshold": HIGH_MATCH_THRESHOLD,
        "medium_match_threshold": MEDIUM_MATCH_THRESHOLD,
        "visible_results": visible_count,
        "high_match_results": status_counts.get("HIGH_MATCH", 0),
        "medium_match_results": status_counts.get("MEDIUM_MATCH", 0),
        "entries": blocklist_count,
        "review_queue_entries": review_queue_count,
    }
    if blocklist_count > 0:
        summary["status"] = PROMOTION_STATUS_PROMOTED
        summary["message"] = (
            f"Promoted {blocklist_count} HIGH_MATCH domain(s) to the blocklists; "
            f"{review_queue_count} finding(s) are queued for analyst review."
        )
    elif visible_count == 0:
        summary["status"] = PROMOTION_STATUS_NO_VISIBLE
        summary["message"] = (
            "No promotions this cycle: the run produced no visible (non-canonical) findings to score."
        )
    elif review_queue_count > 0:
        summary["status"] = PROMOTION_STATUS_NONE
        summary["message"] = (
            f"No promotions this cycle: 0 of {visible_count} visible finding(s) reached HIGH_MATCH "
            f"(score >= {HIGH_MATCH_THRESHOLD}); {review_queue_count} MEDIUM_MATCH finding(s) are "
            "queued in the review queue for analyst judgment."
        )
    else:
        summary["status"] = PROMOTION_STATUS_NONE
        summary["message"] = (
            f"No promotions this cycle: 0 of {visible_count} visible finding(s) reached HIGH_MATCH "
            f"(score >= {HIGH_MATCH_THRESHOLD}) and no MEDIUM_MATCH findings were queued for review."
        )
    return summary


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


def write_hosts_blocklist(
    path: Path,
    domains: Sequence[str],
    title: str,
    generated_at: str,
    empty_note: str = "",
) -> None:
    """Write an exact-host blocklist in hosts-file format."""
    path.parent.mkdir(parents=True, exist_ok=True)
    unique_domains = sorted({normalize_domain(domain) for domain in domains if normalize_domain(domain)})
    lines = [
        f"# {title}",
        f"# Generated: {generated_at}",
        "# Format: Hosts file (0.0.0.0 hostname) - exact hostnames preserved",
        f"# Entries: {len(unique_domains)}",
    ]
    if not unique_domains and empty_note:
        lines.append(f"# {empty_note}")
    lines.append("")
    lines.extend(f"{HOSTS_PREFIX}{domain}" for domain in unique_domains)
    atomic_write_text(path, "\n".join(lines) + "\n")


def write_rpz_blocklist(
    path: Path,
    domains: Sequence[str],
    title: str,
    generated_at: str,
    empty_note: str = "",
) -> None:
    """Write an exact-host blocklist in RPZ format."""
    path.parent.mkdir(parents=True, exist_ok=True)
    unique_domains = sorted({normalize_domain(domain) for domain in domains if normalize_domain(domain)})
    lines = [
        f"; {title}",
        f"; Generated: {generated_at}",
        "; Format: RPZ zone file (<hostname> CNAME .) - exact hostnames preserved",
        f"; Entries: {len(unique_domains)}",
    ]
    if not unique_domains and empty_note:
        lines.append(f"; {empty_note}")
    lines.append("")
    lines.extend(f"{domain} CNAME ." for domain in unique_domains)
    atomic_write_text(path, "\n".join(lines) + "\n")


def prune_stale_published_files(directories: Sequence[Path], keep: Set[Path]) -> List[Path]:
    """Delete the published files this run no longer produces, and nothing else.

    The tree used to be deleted up front, so a run killed between the delete and
    the writes left empty directories behind, and `update_active_impersonation.yml`
    commits that tree: every subscriber URL under it 404'd until the next good
    run. Pruning after the writes closes that window from the safe side - a kill
    leaves stale extra files, which are harmless, never missing ones.
    """
    removed: List[Path] = []
    resolved_keep = {path.resolve() for path in keep}
    for directory in directories:
        if not directory.exists():
            continue
        for path in sorted(directory.rglob("*")):
            if path.is_file() and path.resolve() not in resolved_keep:
                path.unlink()
                removed.append(path)
        for path in sorted(directory.rglob("*"), key=lambda item: len(item.parts), reverse=True):
            if path.is_dir() and not any(path.iterdir()):
                path.rmdir()
    return removed


def write_blocklist_outputs(
    base_dir: Path,
    generated_at: str,
    target_reports: Sequence[Dict],
    empty_note: str = "",
) -> Dict:
    """Write aggregated and per-target blocking lists plus the analyst review queue."""
    category_dir = base_dir / "categories"
    lists_dir = base_dir / "lists"
    review_dir = base_dir / REVIEW_QUEUE_DIRNAME
    for live_dir in (category_dir, lists_dir, review_dir):
        live_dir.mkdir(parents=True, exist_ok=True)

    written: List[Path] = []
    aggregated_domains = set()
    review_domains = set()
    target_outputs: List[Dict] = []

    for target in sorted(target_reports, key=lambda item: item["name"]):
        domains = sorted({normalize_domain(domain) for domain in target.get("blocklist_domains", []) if normalize_domain(domain)})
        review_domains.update(
            normalize_domain(domain)
            for domain in target.get("review_queue_domains", [])
            if normalize_domain(domain)
        )
        if not domains:
            continue

        hosts_rel = Path("lists") / f"{target['service_id']}.txt"
        rpz_rel = Path("lists") / f"{target['service_id']}.rpz"
        write_hosts_blocklist(base_dir / hosts_rel, domains, f"{target['name']} Active Impersonation Blocklist", generated_at)
        write_rpz_blocklist(base_dir / rpz_rel, domains, f"{target['name']} Active Impersonation Blocklist", generated_at)
        written.extend((base_dir / hosts_rel, base_dir / rpz_rel))
        aggregated_domains.update(domains)
        target_outputs.append(
            {
                "service_id": target["service_id"],
                "name": target["name"],
                "count": len(domains),
                "hosts_path": hosts_rel.as_posix(),
                "rpz_path": rpz_rel.as_posix(),
            }
        )

    category_hosts_rel = Path("categories") / f"{ACTIONABLE_CATEGORY_NAME}.txt"
    category_rpz_rel = Path("categories") / f"{ACTIONABLE_CATEGORY_NAME}.rpz"
    written.extend((base_dir / category_hosts_rel, base_dir / category_rpz_rel))
    write_hosts_blocklist(
        base_dir / category_hosts_rel,
        sorted(aggregated_domains),
        "Active Impersonation Blocklist",
        generated_at,
        empty_note,
    )
    write_rpz_blocklist(
        base_dir / category_rpz_rel,
        sorted(aggregated_domains),
        "Active Impersonation Blocklist",
        generated_at,
        empty_note,
    )

    review_hosts_rel = REVIEW_QUEUE_HOSTS_REL
    review_rpz_rel = REVIEW_QUEUE_RPZ_REL
    written.extend((base_dir / review_hosts_rel, base_dir / review_rpz_rel))
    write_hosts_blocklist(
        base_dir / review_hosts_rel,
        sorted(review_domains),
        "Active Impersonation Review Queue (MEDIUM_MATCH candidates, not blocked)",
        generated_at,
        "No review candidates this cycle: no MEDIUM_MATCH findings were recorded.",
    )
    write_rpz_blocklist(
        base_dir / review_rpz_rel,
        sorted(review_domains),
        "Active Impersonation Review Queue (MEDIUM_MATCH candidates, not blocked)",
        generated_at,
        "No review candidates this cycle: no MEDIUM_MATCH findings were recorded.",
    )

    prune_stale_published_files((category_dir, lists_dir, review_dir), set(written))

    return {
        "count": len(aggregated_domains),
        "category_hosts": category_hosts_rel.as_posix(),
        "category_rpz": category_rpz_rel.as_posix(),
        "review_queue": {
            "count": len(review_domains),
            "hosts_path": review_hosts_rel.as_posix(),
            "rpz_path": review_rpz_rel.as_posix(),
        },
        "targets": target_outputs,
    }


def write_results_tsv(path: Path, results: Sequence[AuditResult]) -> None:
    """Write a flat TSV report for spreadsheet-friendly review."""
    buffer = io.StringIO()

    writer = csv.writer(buffer, delimiter="\t")
    writer.writerow(
        [
            "TARGET",
            "DOMAIN",
            "STATUS",
            "SCORE",
            "MATCHED_SEED",
            "MATCHED_REDIRECT_HOST",
            "IP",
            "SCHEME",
            "HTTP_STATUS",
            "REDIRECT_HOST",
            "TITLE_SIMILARITY",
            "CONTENT_SIMILARITY",
            "SSL_ISSUER",
            "SERVER_BANNER",
            "NOTE",
        ]
    )
    for result in results:
        writer.writerow(
            [
                result.target_name,
                result.domain,
                result.status,
                result.score,
                result.matched_seed,
                result.matched_redirect_host,
                result.ip,
                result.scheme,
                result.http_status,
                result.redirect_host,
                result.title_similarity,
                result.content_similarity,
                result.issuer,
                result.banner,
                result.note,
            ]
        )

    atomic_write_text(path, buffer.getvalue())



def write_json_report(path: Path, report: Dict) -> None:
    """Write a machine-readable JSON report."""
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(report, indent=2, sort_keys=True) + "\n")


def write_readme(path: Path, report: Dict, results: Sequence[AuditResult]) -> None:
    """Render a Markdown summary of the active impersonation review results."""
    path.parent.mkdir(parents=True, exist_ok=True)
    settings = report["settings"]
    targets = report["targets"]
    overall = report["summary"]["statuses"]
    blocklists = report["blocklists"]
    lines: List[str] = []

    lines.append("# Active Impersonation Review\n")
    lines.append(f"**Generated:** {report['generated_at']}\n")
    lines.append(
        "This stage scores live DNSTwist lookalike domains against the real brand sites using "
        "lightweight fingerprinting, then emits conservative blocking lists from only the highest-confidence "
        "non-canonical findings.\n"
    )
    lines.append("Quick links:\n")
    lines.append("- [Back to Hardening](../README.md)")
    lines.append("- [Back to Repo Root](../../README.md)\n")
    lines.append("## What This Means\n")
    lines.append("- **HIGH_MATCH** - the candidate looks materially like the baseline and deserves immediate review")
    lines.append("- **MEDIUM_MATCH** - some signals line up, but it still needs analyst judgment")
    lines.append("- **LOW_MATCH / INCONCLUSIVE** - weak resemblance or not enough content to decide")
    lines.append("- **OFFLINE / ERROR** - the candidate did not respond cleanly during this run\n")
    lines.append(
        "Domains that only canonical-redirect to the real brand are filtered out of the visible findings and are "
        "**not** added to the blocking lists.\n"
    )

    lines.append("## Settings\n")
    lines.append(f"- Targets audited: `{report['summary']['targets_audited']}`")
    lines.append(f"- Candidate domains audited: `{report['summary']['domains_audited']}`")
    lines.append(f"- Visible findings kept: `{report['summary']['visible_results']}`")
    lines.append(f"- Canonical brand redirects filtered out: `{report['summary']['filtered_brand_redirects']}`")
    lines.append(f"- Blocklist entries emitted: `{report['summary']['blocklist_entries']}`")
    lines.append(f"- Max workers: `{settings['max_workers']}`")
    lines.append(f"- Target jobs: `{settings['target_jobs']}`")
    lines.append(f"- Connect timeout: `{settings['connect_timeout']}` seconds")
    lines.append(f"- Read timeout: `{settings['read_timeout']}` seconds")
    lines.append(f"- Max response bytes: `{settings['max_response_bytes']}`")
    if settings["max_domains_per_target"] is None:
        lines.append("- Max domains per target: `unlimited`")
    else:
        lines.append(f"- Max domains per target: `{settings['max_domains_per_target']}`")
    lines.append(f"- TSV report: [results.tsv](results.tsv)")
    lines.append(f"- JSON report: [report.json](report.json)")
    lines.append(f"- Aggregated hosts blocklist: [{blocklists['category_hosts']}]({blocklists['category_hosts']})")
    lines.append(f"- Aggregated RPZ blocklist: [{blocklists['category_rpz']}]({blocklists['category_rpz']})\n")

    promotion = report.get("promotion", {})
    review_queue = blocklists.get("review_queue", {})
    lines.append("## Promotion Rule\n")
    lines.append(
        f"- Rule: {promotion.get('rule', PROMOTION_RULE)}"
    )
    lines.append(
        f"- Promotion status this run: `{report['summary'].get('promotion_status', 'unknown')}`"
    )
    lines.append(
        f"- Last promoted count: `{report['summary']['blocklist_entries']}` blocklist domain(s) "
        f"from `{report['summary']['visible_results']}` visible finding(s)"
    )
    lines.append(
        f"- Last review queue count: `{report['summary'].get('review_queue_entries', review_queue.get('count', 0))}` "
        "domain(s) awaiting analyst judgment"
    )
    lines.append(
        f"- Review queue artifacts: [{review_queue.get('hosts_path', REVIEW_QUEUE_HOSTS_REL.as_posix())}]"
        f"({review_queue.get('hosts_path', REVIEW_QUEUE_HOSTS_REL.as_posix())}), "
        f"[{review_queue.get('rpz_path', REVIEW_QUEUE_RPZ_REL.as_posix())}]"
        f"({review_queue.get('rpz_path', REVIEW_QUEUE_RPZ_REL.as_posix())})"
    )
    if promotion.get("message"):
        lines.append(f"\n> {promotion['message']}\n")

    lines.append("## Overall Summary\n")
    lines.append("| HIGH | MEDIUM | LOW | INCONCLUSIVE | OFFLINE | ERROR |")
    lines.append("|------|--------|-----|--------------|---------|-------|")
    lines.append(
        f"| {overall['HIGH_MATCH']} | {overall['MEDIUM_MATCH']} | {overall['LOW_MATCH']} | "
        f"{overall['INCONCLUSIVE']} | {overall['OFFLINE']} | {overall['ERROR']} |"
    )
    lines.append("")

    lines.append("## Blocking Lists\n")
    lines.append(
        f"Only `HIGH_MATCH` domains (score >= {HIGH_MATCH_THRESHOLD}) that do **not** canonical-redirect "
        "to the real brand are added to these exact-host blocklists.\n"
    )
    lines.append("| Output | Entries | File |")
    lines.append("|--------|---------|------|")
    lines.append(
        f"| Hosts | {blocklists['count']} | [{blocklists['category_hosts']}]({blocklists['category_hosts']}) |"
    )
    lines.append(
        f"| RPZ | {blocklists['count']} | [{blocklists['category_rpz']}]({blocklists['category_rpz']}) |"
    )
    lines.append(
        f"| Review queue (not blocked) | {review_queue.get('count', 0)} | "
        f"[{review_queue.get('hosts_path', REVIEW_QUEUE_HOSTS_REL.as_posix())}]"
        f"({review_queue.get('hosts_path', REVIEW_QUEUE_HOSTS_REL.as_posix())}) |"
    )
    lines.append("")

    lines.append("## Per-Target Summary\n")
    lines.append("| Target | Seeds | Audited | Visible | Blocklist | Review Queue | Filtered Redirects | High | Medium | Low | Offline | Errors | Note |")
    lines.append("|--------|-------|---------|---------|-----------|--------------|--------------------|------|--------|-----|---------|--------|------|")
    for target in sorted(targets, key=lambda item: item["name"]):
        counts = target["status_counts"]
        lines.append(
            f"| {target['name']} | {len(target['seed_domains'])} | {target['audited_count']} | "
            f"{target.get('visible_count', target['audited_count'])} | {target.get('blocklist_count', 0)} | "
            f"{target.get('review_queue_count', 0)} | "
            f"{target.get('filtered_redirect_count', 0)} | {counts['HIGH_MATCH']} | {counts['MEDIUM_MATCH']} | "
            f"{counts['LOW_MATCH']} | {counts['OFFLINE']} | {counts['ERROR']} | {target.get('note', '')} |"
        )
    lines.append("")

    lines.append("## Per-Target Blocking Lists\n")
    if not blocklists["targets"]:
        lines.append("No block-worthy domains were emitted in this run.\n")
    else:
        lines.append("| Target | Entries | Hosts | RPZ |")
        lines.append("|--------|---------|-------|-----|")
        for target in blocklists["targets"]:
            lines.append(
                f"| {target['name']} | {target['count']} | [{target['hosts_path']}]({target['hosts_path']}) | "
                f"[{target['rpz_path']}]({target['rpz_path']}) |"
            )
        lines.append("")

    suspicious = [
        result
        for result in results
        if result.status in {"HIGH_MATCH", "MEDIUM_MATCH"}
    ]
    suspicious = sorted(
        suspicious,
        key=lambda item: (-item.score, -float(item.content_similarity), item.domain),
    )[:25]

    lines.append("## Top Suspicious Matches\n")
    if not suspicious:
        lines.append("No high-confidence or medium-confidence matches were found in this run.\n")
    else:
        lines.append("| Target | Domain | Status | Score | Baseline | Redirect | Title | Content |")
        lines.append("|--------|--------|--------|-------|----------|----------|-------|---------|")
        for result in suspicious:
            lines.append(
                f"| {result.target_name} | `{result.domain}` | {result.status} | {result.score} | "
                f"`{result.matched_seed}` | `{result.redirect_host}` | {result.title_similarity} | "
                f"{result.content_similarity} |"
            )
        lines.append("")

    lines.append("## Operational Notes\n")
    lines.append("1. Canonical redirects to the real brand are intentionally excluded from both the report rows and the blocklists")
    lines.append(
        f"2. The blocking lists are conservative and only include `HIGH_MATCH` domains (score >= {HIGH_MATCH_THRESHOLD})"
    )
    lines.append(
        f"3. `MEDIUM_MATCH` findings are written to the review queue "
        f"(see the Promotion Rule section) and must be reviewed manually before promoting them anywhere"
    )
    lines.append(
        "4. A run that promotes nothing records an explicit `no_promotions` status in `report.json` and this README "
        "instead of silently publishing an unexplained empty feed"
    )
    lines.append("5. Re-run the report when you regenerate hardening lists or change target coverage\n")

    atomic_write_text(path, "\n".join(lines))


def build_target_list(
    config_path: Path,
    selected_targets: set[str],
) -> List[Dict]:
    """Load and normalize configured hardening targets."""
    config = generate_twisted.load_config(config_path)
    defaults = config.get("defaults", {})

    targets = [
        generate_twisted.merge_target_config(defaults, target)
        for target in config["targets"]
    ]
    if selected_targets:
        targets = [target for target in targets if target["service_id"] in selected_targets]

    return [target for target in targets if target["enabled"]]


def load_candidate_domains(target: Dict) -> List[str]:
    """Load candidate domains for one target from the generated hardening list."""
    path = generate_twisted.HARDENING_LISTS_DIR / target["category"] / f"{target['service_id']}.txt"
    if not path.exists():
        raise FileNotFoundError(
            f"generated hardening list is missing for {target['service_id']}: {path}"
        )
    return read_hosts_domains(path)


def build_baselines(
    target: Dict,
    connect_timeout: float,
    read_timeout: float,
    max_response_bytes: int,
) -> Tuple[List[Fingerprint], List[str]]:
    """Build reachable baseline fingerprints from a target's seed domains."""
    baselines: List[Fingerprint] = []
    warnings_list: List[str] = []

    for seed_domain in target["seed_domains"]:
        fingerprint = get_baseline_fingerprint(
            seed_domain,
            connect_timeout,
            read_timeout,
            max_response_bytes,
        )
        if fingerprint.reachable:
            baselines.append(fingerprint)
        else:
            warning = f"{target['service_id']} baseline failed for {seed_domain}: {fingerprint.error}"
            warnings_list.append(warning)
            LOGGER.warning(warning)

    return baselines, warnings_list


def audit_target(
    target: Dict,
    max_workers: int,
    connect_timeout: float,
    read_timeout: float,
    max_response_bytes: int,
    max_domains_per_target: Optional[int],
) -> Tuple[Dict, List[AuditResult], List[str]]:
    """Audit all selected candidate domains for one target."""
    LOGGER.info("Auditing target %s", target["name"])
    warnings_list: List[str] = []
    candidate_domains = load_candidate_domains(target)
    selected_domains = limit_candidate_domains(
        candidate_domains,
        target["seed_domains"],
        max_domains_per_target,
    )

    baselines, baseline_warnings = build_baselines(
        target,
        connect_timeout,
        read_timeout,
        max_response_bytes,
    )
    warnings_list.extend(baseline_warnings)

    if not baselines:
        note = "Skipped target because no reachable baselines were available."
        warning = f"{target['service_id']} skipped: no reachable baselines available"
        LOGGER.warning(warning)
        warnings_list.append(warning)
        target_summary = {
            "service_id": target["service_id"],
            "name": target["name"],
            "category": target["category"],
            "seed_domains": target["seed_domains"],
            "candidate_count": len(candidate_domains),
            "audited_count": 0,
            "visible_count": 0,
            "filtered_redirect_count": 0,
            "blocklist_count": 0,
            "blocklist_domains": [],
            "status_counts": empty_status_counts(),
            "baselines": [],
            "results": [],
            "note": note,
        }
        return target_summary, [], warnings_list

    LOGGER.info(
        "Target %s: %d candidate(s), auditing %d with %d baseline(s) and %d worker(s)",
        target["name"],
        len(candidate_domains),
        len(selected_domains),
        len(baselines),
        max_workers,
    )

    results: List[AuditResult] = []
    completed = 0
    total = len(selected_domains)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {
            executor.submit(
                audit_domain,
                domain,
                baselines,
                target["service_id"],
                target["name"],
                connect_timeout,
                read_timeout,
                max_response_bytes,
            ): domain
            for domain in selected_domains
        }

        for future in as_completed(future_map):
            try:
                results.append(future.result())
            except Exception as exc:  # pragma: no cover - defensive safety net
                domain = future_map[future]
                warning = f"{target['service_id']} probe crashed for {domain}: {exc}"
                LOGGER.warning(warning)
                warnings_list.append(warning)
            completed += 1
            if total and (completed % PROGRESS_LOG_INTERVAL == 0 or completed == total):
                LOGGER.info(
                    "Target %s progress: %d/%d candidate(s) audited",
                    target["name"],
                    completed,
                    total,
                )

    results.sort(
        key=lambda item: (-item.score, -float(item.content_similarity), item.domain)
    )
    visible_results, filtered_redirects = partition_visible_results(results)
    status_counts = count_statuses(visible_results)
    blocklist_domains = select_blocklist_domains(visible_results)
    review_queue_domains = select_review_queue_domains(visible_results)

    target_summary = {
        "service_id": target["service_id"],
        "name": target["name"],
        "category": target["category"],
        "seed_domains": target["seed_domains"],
        "candidate_count": len(candidate_domains),
        "audited_count": len(results),
        "visible_count": len(visible_results),
        "filtered_redirect_count": len(filtered_redirects),
        "blocklist_count": len(blocklist_domains),
        "blocklist_domains": blocklist_domains,
        "review_queue_count": len(review_queue_domains),
        "review_queue_domains": review_queue_domains,
        "status_counts": status_counts,
        "baselines": [asdict(item) for item in baselines],
        "results": [asdict(item) for item in visible_results],
    }
    if max_domains_per_target is not None and len(candidate_domains) > max_domains_per_target:
        target_summary["note"] = (
            f"Audited the top {max_domains_per_target} domains by lexical similarity out of "
            f"{len(candidate_domains)} generated candidates."
        )

    LOGGER.info(
        "Completed target %s: %d audited, %d high, %d medium, %d offline, %d error",
        target["name"],
        len(results),
        status_counts["HIGH_MATCH"],
        status_counts["MEDIUM_MATCH"],
        status_counts["OFFLINE"],
        status_counts["ERROR"],
    )

    return target_summary, visible_results, warnings_list


def ensure_placeholder_readme(path: Path) -> None:
    """Ensure the output directory at least contains a README when no report exists yet."""
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        path,
        "# Active Impersonation Review\n\n"
        "Run `python3 scripts/generate_active_impersonation.py` after generating hardening lists "
        "or trigger the `Update Active Impersonation Review` workflow to populate this directory "
        "with review reports.\n",
    )


def finalize_report(
    output_dir: Path,
    target_reports: Sequence[Dict],
    all_results: Sequence[AuditResult],
    generated_at: str,
    settings: Dict,
    warnings_list: Sequence[str],
) -> Dict:
    """Write every report artifact and return the report that was emitted."""
    all_results = sorted(
        all_results,
        key=lambda item: (-item.score, -float(item.content_similarity), item.target_name, item.domain),
    )
    total_audited = sum(target["audited_count"] for target in target_reports)
    total_filtered_redirects = sum(target.get("filtered_redirect_count", 0) for target in target_reports)
    summary_counts = count_statuses(all_results)
    review_queue_count = len(select_review_queue_domains(all_results))
    promotion = build_promotion_summary(
        summary_counts,
        len(all_results),
        sum(len(target.get("blocklist_domains", [])) for target in target_reports),
        review_queue_count,
    )
    blocklists = write_blocklist_outputs(
        output_dir,
        generated_at,
        target_reports,
        empty_note=str(promotion["message"]),
    )

    report = {
        "generated_at": generated_at,
        "settings": settings,
        "summary": {
            "targets_audited": len(target_reports),
            "domains_audited": total_audited,
            "visible_results": len(all_results),
            "filtered_brand_redirects": total_filtered_redirects,
            "blocklist_entries": blocklists["count"],
            "review_queue_entries": review_queue_count,
            "promotion_status": promotion["status"],
            "statuses": summary_counts,
        },
        "promotion": promotion,
        "blocklists": blocklists,
        "targets": list(target_reports),
        "warnings": list(warnings_list),
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    write_json_report(output_dir / ACTIVE_REPORT_JSON.name, report)
    write_results_tsv(output_dir / ACTIVE_REPORT_TSV.name, all_results)
    write_readme(output_dir / ACTIVE_REPORT_README.name, report, all_results)

    LOGGER.info("Active impersonation review complete")
    LOGGER.info("Targets audited: %d", len(target_reports))
    LOGGER.info("Domains audited: %d", total_audited)
    LOGGER.info("Visible findings kept: %d", len(all_results))
    LOGGER.info("Canonical brand redirects filtered: %d", total_filtered_redirects)
    LOGGER.info("Blocklist entries emitted: %d", blocklists["count"])
    LOGGER.info("Review queue entries emitted: %d", review_queue_count)
    LOGGER.info("Promotion status: %s", promotion["status"])
    LOGGER.warning("%s", promotion["message"])
    return report


def load_reused_report(report_path: Path) -> Tuple[Dict, List[Dict], List[AuditResult]]:
    """Reload a recorded report so its artifacts can be re-rendered without new probes.

    Filtered canonical redirects are not stored per-result in the report, so the recorded
    ``filtered_redirect_count`` is preserved instead of being recomputed from scratch.
    """
    report = json.loads(report_path.read_text(encoding="utf-8"))
    target_reports = report["targets"]
    all_results: List[AuditResult] = []
    for target in target_reports:
        recorded_filtered = target.get("filtered_redirect_count", 0)
        target_results = [AuditResult(**item) for item in target.get("results", [])]
        visible_results, filtered_redirects = partition_visible_results(target_results)
        blocklist_domains = select_blocklist_domains(visible_results)
        review_queue_domains = select_review_queue_domains(visible_results)
        target["visible_count"] = len(visible_results)
        target["filtered_redirect_count"] = recorded_filtered + len(filtered_redirects)
        target["blocklist_count"] = len(blocklist_domains)
        target["blocklist_domains"] = blocklist_domains
        target["review_queue_count"] = len(review_queue_domains)
        target["review_queue_domains"] = review_queue_domains
        target["status_counts"] = count_statuses(visible_results)
        all_results.extend(visible_results)
    return report, target_reports, all_results


def build_resolution_scope(cli_value: Optional[str]) -> Tuple[Optional[str], AbstractContextManager]:
    """Return the configured nameservers plus a scope that resolves through them.

    Every lookup and connection in the run must go through the build resolver:
    resolving through the LAN filtering resolver makes a blocked candidate
    answer 0.0.0.0/REFUSED, which this audit records as OFFLINE.
    """
    nameservers = resolve_nameservers(cli_value)
    if not nameservers:
        LOGGER.warning(
            "No build resolver configured (ACTIVE_IMPERSONATION_NAMESERVERS / "
            "DNSTWIST_NAMESERVERS); name resolution uses the system resolver, which "
            "may be the filtering resolver and misreport blocked candidates as OFFLINE"
        )
        return None, nullcontext()

    parsed_nameservers = build_resolver.parse_nameservers(nameservers)
    probe = build_resolver.require_unfiltered(build_resolver.probe(parsed_nameservers))
    LOGGER.info(
        "Resolving through build resolver %s (%s answered %s)",
        nameservers,
        probe.domain,
        ", ".join(probe.addresses),
    )
    return nameservers, build_resolver.nameserver_resolution(parsed_nameservers)


def run_target_audits(
    targets: Sequence[Dict],
    max_workers: int,
    target_jobs: int,
    connect_timeout: float,
    read_timeout: float,
    max_response_bytes: int,
    max_domains_per_target: Optional[int],
) -> Tuple[List[AuditResult], List[Dict], List[str]]:
    """Audit every selected target and return results, target reports and warnings."""
    all_results: List[AuditResult] = []
    target_reports: List[Dict] = []
    warnings_list: List[str] = []

    with ThreadPoolExecutor(max_workers=target_jobs) as executor:
        future_map = {
            executor.submit(
                audit_target,
                target,
                max_workers,
                connect_timeout,
                read_timeout,
                max_response_bytes,
                max_domains_per_target,
            ): target
            for target in targets
        }

        for future in as_completed(future_map):
            target = future_map[future]
            try:
                target_report, results, target_warnings = future.result()
            except Exception as exc:  # pragma: no cover - defensive safety net
                warning = f"{target['service_id']} target audit crashed: {exc}"
                LOGGER.exception("Unexpected target audit failure for %s", target["service_id"])
                warnings_list.append(warning)
                target_report = {
                    "service_id": target["service_id"],
                    "name": target["name"],
                    "category": target["category"],
                    "seed_domains": target["seed_domains"],
                    "candidate_count": 0,
                    "audited_count": 0,
                    "visible_count": 0,
                    "filtered_redirect_count": 0,
                    "blocklist_count": 0,
                    "blocklist_domains": [],
                    "review_queue_count": 0,
                    "review_queue_domains": [],
                    "status_counts": empty_status_counts(),
                    "baselines": [],
                    "results": [],
                    "note": "Target audit crashed before producing a report.",
                }
                results = []
                target_warnings = [warning]

            all_results.extend(results)
            target_reports.append(target_report)
            warnings_list.extend(target_warnings)

    return all_results, target_reports, warnings_list


def main() -> int:
    args = parse_args()
    configure_logging(args.verbose)

    config_path = Path(args.config).resolve()
    output_dir = Path(args.output_dir).resolve()
    selected_targets = resolve_selected_targets(args.target)

    if args.reuse_report:
        try:
            reused_report, reused_targets, reused_results = load_reused_report(
                Path(args.reuse_report).resolve()
            )
        except FileNotFoundError as exc:
            LOGGER.error("%s", exc)
            return 1
        LOGGER.info("Re-rendering artifacts from recorded report %s", args.reuse_report)
        finalize_report(
            output_dir,
            reused_targets,
            reused_results,
            reused_report["generated_at"],
            reused_report.get("settings", {}),
            reused_report.get("warnings", []),
        )
        return 0

    try:
        max_workers = resolve_positive_int(
            args.max_workers,
            "ACTIVE_IMPERSONATION_MAX_WORKERS",
            DEFAULT_MAX_WORKERS,
        )
        target_jobs = resolve_positive_int(
            args.target_jobs,
            "ACTIVE_IMPERSONATION_TARGET_JOBS",
            DEFAULT_TARGET_JOBS,
        )
        connect_timeout = resolve_positive_float(
            args.connect_timeout,
            "ACTIVE_IMPERSONATION_CONNECT_TIMEOUT",
            DEFAULT_CONNECT_TIMEOUT,
        )
        read_timeout = resolve_positive_float(
            args.read_timeout,
            "ACTIVE_IMPERSONATION_READ_TIMEOUT",
            DEFAULT_READ_TIMEOUT,
        )
        max_response_bytes = resolve_positive_int(
            args.max_response_bytes,
            "ACTIVE_IMPERSONATION_MAX_RESPONSE_BYTES",
            DEFAULT_MAX_RESPONSE_BYTES,
        )
        max_domains_per_target = resolve_max_domains_per_target(args.max_domains_per_target)
        nameservers, resolution_scope = build_resolution_scope(args.nameservers)

        targets = build_target_list(config_path, selected_targets)
        if not targets:
            raise RuntimeError("no active impersonation targets selected")

        LOGGER.info(
            "Running active impersonation review for %d target(s) with %d target job(s) and %d per-target worker(s)",
            len(targets),
            target_jobs,
            max_workers,
        )
        with resolution_scope:
            all_results, target_reports, warnings_list = run_target_audits(
                targets,
                max_workers,
                target_jobs,
                connect_timeout,
                read_timeout,
                max_response_bytes,
                max_domains_per_target,
            )

        all_results.sort(
            key=lambda item: (-item.score, -float(item.content_similarity), item.target_name, item.domain)
        )
        finalize_report(
            output_dir,
            target_reports,
            all_results,
            generate_twisted.datetime.now(generate_twisted.timezone.utc).isoformat(),
            {
                "max_workers": max_workers,
                "target_jobs": target_jobs,
                "connect_timeout": connect_timeout,
                "read_timeout": read_timeout,
                "max_response_bytes": max_response_bytes,
                "max_domains_per_target": max_domains_per_target,
                "selected_targets": sorted(selected_targets),
                "nameservers": nameservers,
            },
            warnings_list,
        )
        return 0
    except KeyboardInterrupt:
        LOGGER.error("Interrupted by user")
        return 130
    except RuntimeError as exc:
        LOGGER.error("%s", exc)
        ensure_placeholder_readme(output_dir / ACTIVE_REPORT_README.name)
        return 1
    except FileNotFoundError as exc:
        LOGGER.error("%s", exc)
        ensure_placeholder_readme(output_dir / ACTIVE_REPORT_README.name)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
