"""Data models and status enumerations for LINKGUARD."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class CheckStatus(str, Enum):
    """Standardized status categories across all LINKGUARD checks."""

    CLEAN = "CLEAN"
    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    UNKNOWN = "UNKNOWN"
    ERROR = "ERROR"
    UNAVAILABLE = "UNAVAILABLE"
    SKIPPED = "SKIPPED"
    BLOCKED = "BLOCKED"


class RiskLevel(str, Enum):
    """Risk classification bands (0-100)."""

    LOW = "LOW RISK"
    MODERATE = "MODERATE RISK"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH = "HIGH RISK"
    CRITICAL = "CRITICAL RISK"


@dataclass
class ParsedURL:
    """Structured components extracted from a normalized URL."""

    raw_url: str
    normalized_url: str
    scheme: str
    username: str = ""
    has_credentials: bool = False
    hostname: str = ""
    ascii_hostname: str = ""
    unicode_hostname: str = ""
    port: int | None = None
    effective_port: int = 80
    registered_domain: str = ""
    subdomain: str = ""
    tld: str = ""
    path: str = "/"
    query: str = ""
    query_params: dict[str, list[str]] = field(default_factory=dict)
    fragment: str = ""
    is_ip_host: bool = False
    ip_version: int | None = None
    is_punycode: bool = False
    is_shortener: bool = False
    is_internal_target: bool = False
    internal_reason: str = ""


@dataclass
class URLAnalysisResult:
    """Output of URL structural and lexical anomaly inspection."""

    status: str = "VALID"
    is_https: bool = False
    url_length: int = 0
    subdomain_depth: int = 0
    uncommon_port: bool = False
    uses_ip_address: bool = False
    has_credentials_in_url: bool = False
    has_unicode_or_punycode: bool = False
    has_mixed_scripts: bool = False
    excessive_encoding: bool = False
    suspicious_chars: list[str] = field(default_factory=list)
    suspicious_params: list[str] = field(default_factory=list)
    suspicious_extension: str = ""
    anomalies: list[str] = field(default_factory=list)
    severity_points: int = 0


@dataclass
class PhishingResult:
    """Output of phishing, typosquatting, and lookalike analysis."""

    status: CheckStatus = CheckStatus.CLEAN
    matched_brand: str = ""
    matched_official_domain: str = ""
    lookalike_type: str = ""
    similarity_score: float = 0.0
    suspicious_keywords: list[str] = field(default_factory=list)
    deceptive_subdomains: list[str] = field(default_factory=list)
    suspicious_tld: str = ""
    indicators: list[str] = field(default_factory=list)
    severity_points: int = 0


@dataclass
class ThreatIntelSourceResult:
    """Single threat intelligence provider lookup outcome."""

    source: str
    status: CheckStatus
    summary: str
    threat_type: str = ""
    tags: list[str] = field(default_factory=list)
    reference: str = ""
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ThreatCheckResult:
    """Aggregated threat intelligence results across configured providers."""

    overall_status: CheckStatus = CheckStatus.UNKNOWN
    sources_checked: list[ThreatIntelSourceResult] = field(default_factory=list)
    malicious_sources: list[str] = field(default_factory=list)
    suspicious_sources: list[str] = field(default_factory=list)
    clean_sources: list[str] = field(default_factory=list)
    unknown_sources: list[str] = field(default_factory=list)
    unavailable_sources: list[str] = field(default_factory=list)
    privacy_notes: list[str] = field(default_factory=list)


@dataclass
class RedirectHop:
    """One hop in an HTTP or static meta-refresh redirect chain."""

    hop: int
    url: str
    domain: str
    status_code: int | None = None
    redirect_type: str = "TARGET"  # HTTP, META_REFRESH, TARGET, BLOCKED, ERROR
    resolved_ip: str = ""
    note: str = ""


@dataclass
class RedirectAnalysisResult:
    """Redirect chain inspection summary."""

    status: CheckStatus = CheckStatus.SKIPPED
    summary: str = "Not checked"
    initial_url: str = ""
    final_url: str = ""
    initial_domain: str = ""
    final_domain: str = ""
    redirect_count: int = 0
    domain_changed: bool = False
    downgraded_to_http: bool = False
    shortener_detected: bool = False
    ssrf_blocked: bool = False
    suspicious_redirect: bool = False
    reasons: list[str] = field(default_factory=list)
    hops: list[RedirectHop] = field(default_factory=list)


@dataclass
class DNSResult:
    """DNS resolution record summary."""

    status: CheckStatus = CheckStatus.UNKNOWN
    domain: str = ""
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    all_ips: list[str] = field(default_factory=list)
    has_private_ip: bool = False
    private_ip_reason: str = ""
    error: str = ""


@dataclass
class DomainIntelResult:
    """Combined DNS and RDAP registration intelligence."""

    status: CheckStatus = CheckStatus.UNKNOWN
    domain: str = ""
    dns: DNSResult = field(default_factory=DNSResult)
    registrar: str = ""
    creation_date: str = ""
    expiration_date: str = ""
    updated_date: str = ""
    domain_age_days: int | None = None
    rdap_status: list[str] = field(default_factory=list)
    rdap_nameservers: list[str] = field(default_factory=list)
    rdap_source: str = ""
    indicators: list[str] = field(default_factory=list)
    error: str = ""


@dataclass
class SSLResult:
    """SSL/TLS certificate validation and metadata summary."""

    status: CheckStatus = CheckStatus.SKIPPED
    https_available: bool = False
    is_valid: bool = False
    hostname_match: bool = False
    subject_cn: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    days_remaining: int | None = None
    is_expired: bool = False
    is_self_signed: bool = False
    san_list: list[str] = field(default_factory=list)
    tls_version: str = ""
    cipher_name: str = ""
    error: str = ""


@dataclass
class OfficialVerificationResult:
    """Official website and brand impersonation verification result."""

    status: str = "UNKNOWN"  # OFFICIAL, IMPERSONATION_SUSPECTED, UNKNOWN, OFFICIAL_INSECURE_HTTP
    is_official: bool = False
    entity_name: str = ""
    category: str = ""
    country: str = ""
    matched_domain: str = ""
    claimed_entity: str = ""
    official_domains: list[str] = field(default_factory=list)
    official_reference: str = ""
    reason: str = ""


@dataclass
class RiskFactor:
    """Single explainable contributor to the total risk score."""

    category: str
    points: int
    severity: str
    evidence: str
    source: str


@dataclass
class RiskScoreResult:
    """Final risk score, classification, evidence list, and recommendations."""

    score: int = 0
    classification: RiskLevel = RiskLevel.LOW
    factors: list[RiskFactor] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)
    summary_statement: str = ""


@dataclass
class ScanReport:
    """Complete multi-layered security scan report for one URL."""

    scan_id: str
    url: str
    scan_mode: str
    timestamp: str
    parsed: ParsedURL
    url_analysis: URLAnalysisResult
    phishing: PhishingResult
    threat_intel: ThreatCheckResult
    redirect_analysis: RedirectAnalysisResult
    domain_intel: DomainIntelResult
    ssl_check: SSLResult
    official_check: OfficialVerificationResult
    risk: RiskScoreResult
    sources_checked: list[str] = field(default_factory=list)
    scan_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert scan report recursively into JSON-safe dictionary."""
        return asdict(self)
