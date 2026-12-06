"""Multi-layer Risk Scoring Engine (0-100) for LINKGUARD."""

from __future__ import annotations

from core.models import (
    CheckStatus,
    DomainIntelResult,
    OfficialVerificationResult,
    ParsedURL,
    PhishingResult,
    RedirectAnalysisResult,
    RiskFactor,
    RiskLevel,
    RiskScoreResult,
    SSLResult,
    ThreatCheckResult,
    URLAnalysisResult,
)


def classify_risk_score(score: int) -> RiskLevel:
    """Map numeric risk score (0-100) to official LINKGUARD risk classification."""
    if score >= 80:
        return RiskLevel.CRITICAL
    if score >= 60:
        return RiskLevel.HIGH
    if score >= 40:
        return RiskLevel.SUSPICIOUS
    if score >= 20:
        return RiskLevel.MODERATE
    return RiskLevel.LOW


def calculate_risk_score(
    parsed: ParsedURL,
    url_analysis: URLAnalysisResult,
    phishing: PhishingResult,
    threat_intel: ThreatCheckResult,
    redirect_analysis: RedirectAnalysisResult,
    domain_intel: DomainIntelResult,
    ssl_check: SSLResult,
    official_check: OfficialVerificationResult,
) -> RiskScoreResult:
    """Compute explainable 0-100 risk score weighted across all security layers.

    Verified threat intelligence hits outrank heuristic indicators.
    Clean/unknown findings never claim 100% safety.
    """
    factors: list[RiskFactor] = []
    score = 0

    # 1. Verified Threat Intelligence (highest priority)
    mal_count = len(threat_intel.malicious_sources)
    if mal_count >= 2:
        pts = 85
        score += pts
        factors.append(
            RiskFactor(
                category="Threat Intelligence",
                points=pts,
                severity="CRITICAL",
                evidence=(
                    f"Confirmed malicious by {mal_count} threat intelligence sources: "
                    f"{', '.join(threat_intel.malicious_sources)}."
                ),
                source="Threat Intelligence",
            )
        )
    elif mal_count == 1:
        pts = 65
        score += pts
        factors.append(
            RiskFactor(
                category="Threat Intelligence",
                points=pts,
                severity="HIGH",
                evidence=(
                    f"Reported malicious by threat intelligence source: "
                    f"{threat_intel.malicious_sources[0]}."
                ),
                source=threat_intel.malicious_sources[0],
            )
        )
    elif threat_intel.suspicious_sources:
        pts = 30
        score += pts
        factors.append(
            RiskFactor(
                category="Threat Intelligence",
                points=pts,
                severity="MEDIUM",
                evidence=(
                    f"Flagged suspicious by: {', '.join(threat_intel.suspicious_sources)}."
                ),
                source="Threat Intelligence",
            )
        )

    # 2. SSRF / Internal Network Target
    if (
        parsed.is_internal_target
        or redirect_analysis.ssrf_blocked
        or domain_intel.dns.has_private_ip
        or ssl_check.status == CheckStatus.BLOCKED
    ):
        pts = 70
        score += pts
        reason = (
            parsed.internal_reason
            or domain_intel.dns.private_ip_reason
            or redirect_analysis.summary
        )
        factors.append(
            RiskFactor(
                category="SSRF / Internal Target",
                points=pts,
                severity="CRITICAL",
                evidence=f"Target points to private, loopback, or restricted network space: {reason}",
                source="SSRF Guard",
            )
        )

    # 3. Official Website / Brand Impersonation
    if official_check.status == "IMPERSONATION_SUSPECTED":
        pts = 45
        score += pts
        factors.append(
            RiskFactor(
                category="Brand Impersonation",
                points=pts,
                severity="HIGH",
                evidence=official_check.reason,
                source="Official Domain Registry",
            )
        )
    elif official_check.status == "OFFICIAL_INSECURE_HTTP":
        pts = 15
        score += pts
        factors.append(
            RiskFactor(
                category="Transport Security",
                points=pts,
                severity="MEDIUM",
                evidence=official_check.reason,
                source="Official Domain Registry",
            )
        )

    # 4. Phishing Heuristics (avoid double-counting base impersonation if already scored above)
    phish_pts = phishing.severity_points
    if official_check.status == "IMPERSONATION_SUSPECTED":
        phish_pts = max(0, phish_pts - 35)
    if phish_pts > 0:
        capped_phish = min(phish_pts, 40)
        score += capped_phish
        factors.append(
            RiskFactor(
                category="Phishing Indicators",
                points=capped_phish,
                severity="HIGH" if capped_phish >= 25 else "MEDIUM",
                evidence="; ".join(phishing.indicators) or "Phishing pattern indicators detected.",
                source="Phishing Detector",
            )
        )

    # 5. URL Structural Anomalies
    if url_analysis.severity_points > 0:
        # Avoid overlapping credit with phishing credential/mixed-script bonus
        struct_pts = url_analysis.severity_points
        if phishing.severity_points >= 20:
            if url_analysis.has_credentials_in_url:
                struct_pts = max(5, struct_pts - 10)
            if url_analysis.has_mixed_scripts:
                struct_pts = max(5, struct_pts - 10)
        struct_pts = min(struct_pts, 35)
        score += struct_pts
        factors.append(
            RiskFactor(
                category="URL Structure",
                points=struct_pts,
                severity="MEDIUM" if struct_pts >= 15 else "LOW",
                evidence="; ".join(url_analysis.anomalies),
                source="URL Structure Analyzer",
            )
        )

    # 6. Redirect Behavior
    if redirect_analysis.shortener_detected and redirect_analysis.status == CheckStatus.SKIPPED:
        pts = 10
        score += pts
        factors.append(
            RiskFactor(
                category="Hidden Redirect",
                points=pts,
                severity="LOW",
                evidence="URL shortener masks destination; run Active Scan to expand safely.",
                source="Redirect Analyzer",
            )
        )
    elif redirect_analysis.suspicious_redirect and not redirect_analysis.ssrf_blocked:
        pts = 25 if redirect_analysis.downgraded_to_http or redirect_analysis.domain_changed else 12
        score += pts
        factors.append(
            RiskFactor(
                category="Redirect Behavior",
                points=pts,
                severity="MEDIUM" if pts >= 20 else "LOW",
                evidence="; ".join(redirect_analysis.reasons) or redirect_analysis.summary,
                source="Redirect Analyzer",
            )
        )

    # 7. SSL/TLS Certificate Findings
    if ssl_check.status == CheckStatus.SUSPICIOUS and parsed.scheme == "https":
        pts = 25
        score += pts
        factors.append(
            RiskFactor(
                category="SSL/TLS Certificate",
                points=pts,
                severity="HIGH",
                evidence=ssl_check.error or "SSL/TLS certificate validation failed.",
                source="SSL/TLS Checker",
            )
        )
    elif ssl_check.status == CheckStatus.ERROR and parsed.scheme == "https":
        pts = 12
        score += pts
        factors.append(
            RiskFactor(
                category="SSL/TLS Connection",
                points=pts,
                severity="MEDIUM",
                evidence=ssl_check.error or "Unable to complete TLS handshake.",
                source="SSL/TLS Checker",
            )
        )

    # 8. DNS & Domain Age Intelligence
    if domain_intel.dns.status in (CheckStatus.ERROR, CheckStatus.UNKNOWN) and not parsed.is_internal_target:
        pts = 8
        score += pts
        factors.append(
            RiskFactor(
                category="DNS Resolution",
                points=pts,
                severity="LOW",
                evidence=domain_intel.dns.error or "Domain failed to resolve via DNS.",
                source="DNS Checker",
            )
        )
    if domain_intel.domain_age_days is not None:
        if domain_intel.domain_age_days < 30:
            pts = 15
            score += pts
            factors.append(
                RiskFactor(
                    category="Domain Age",
                    points=pts,
                    severity="MEDIUM",
                    evidence=(
                        f"Domain registered only {domain_intel.domain_age_days} days ago "
                        "(risk indicator only, not standalone proof)."
                    ),
                    source="RDAP Domain Intel",
                )
            )
        elif domain_intel.domain_age_days < 90:
            pts = 7
            score += pts
            factors.append(
                RiskFactor(
                    category="Domain Age",
                    points=pts,
                    severity="LOW",
                    evidence=f"Domain registered {domain_intel.domain_age_days} days ago.",
                    source="RDAP Domain Intel",
                )
            )

    # 9. Protective adjustment ONLY when verified official over HTTPS with no threats/redirects
    if (
        official_check.status == "OFFICIAL"
        and mal_count == 0
        and not threat_intel.suspicious_sources
        and not redirect_analysis.suspicious_redirect
        and not ssl_check.status == CheckStatus.SUSPICIOUS
    ):
        score = max(0, score - 10)

    final_score = max(0, min(100, score))
    classification = classify_risk_score(final_score)

    # Build actionable, honest recommendations
    recommendations: list[str] = []
    if classification in (RiskLevel.CRITICAL, RiskLevel.HIGH):
        recommendations.append(
            "DO NOT open this link or enter credentials, OTP codes, or payment details."
        )
        if mal_count > 0:
            recommendations.append(
                f"Threat intelligence flagged this URL ({', '.join(threat_intel.malicious_sources)}). Block or report it to your security team."
            )
        if official_check.status == "IMPERSONATION_SUSPECTED":
            recommendations.append(
                f"Navigate directly to the official reference ({official_check.official_reference or ', '.join(official_check.official_domains)}) instead of using this link."
            )
        if parsed.is_internal_target or redirect_analysis.ssrf_blocked:
            recommendations.append(
                "Target points to a local/internal/metadata IP address (SSRF risk). Do not forward or fetch from untrusted inputs."
            )
    elif classification == RiskLevel.SUSPICIOUS:
        recommendations.append(
            "Exercise strong caution. Multiple structural or behavioral anomalies were detected."
        )
        recommendations.append(
            "Verify the sender and domain independently before clicking or authenticating."
        )
    elif classification == RiskLevel.MODERATE:
        recommendations.append(
            "Proceed carefully. Review the warning indicators (such as unencrypted HTTP, new domain, or shortened link) before trusting."
        )
    else:
        recommendations.append(
            "No known threat was identified by the available checks."
        )
        recommendations.append(
            "This result does not guarantee that the website is completely safe."
        )

    if redirect_analysis.shortener_detected and redirect_analysis.status == CheckStatus.SKIPPED:
        recommendations.append(
            "Re-scan in Active Mode or run Redirect Analysis to inspect the real destination behind the URL shortener."
        )

    summary_statement = (
        f"Score {final_score}/100 ({classification.value}) based on {len(factors)} indicator(s)."
        if factors
        else f"Score {final_score}/100 ({classification.value}) — no elevated indicators found."
    )

    return RiskScoreResult(
        score=final_score,
        classification=classification,
        factors=factors,
        recommended_actions=recommendations,
        summary_statement=summary_statement,
    )
