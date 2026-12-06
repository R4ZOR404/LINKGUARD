"""Unit tests for core.risk_engine scoring and classification rules."""

from __future__ import annotations

from core.models import (
    CheckStatus,
    DNSResult,
    DomainIntelResult,
    OfficialVerificationResult,
    RedirectAnalysisResult,
    RiskLevel,
    SSLResult,
    ThreatCheckResult,
    ThreatIntelSourceResult,
)
from core.official_checker import verify_official_website
from core.phishing_detector import detect_phishing
from core.risk_engine import calculate_risk_score, classify_risk_score
from core.url_analyzer import analyze_url_structure
from core.url_parser import parse_url


def test_risk_classification_bands() -> None:
    assert classify_risk_score(0) == RiskLevel.LOW
    assert classify_risk_score(19) == RiskLevel.LOW
    assert classify_risk_score(20) == RiskLevel.MODERATE
    assert classify_risk_score(39) == RiskLevel.MODERATE
    assert classify_risk_score(40) == RiskLevel.SUSPICIOUS
    assert classify_risk_score(59) == RiskLevel.SUSPICIOUS
    assert classify_risk_score(60) == RiskLevel.HIGH
    assert classify_risk_score(79) == RiskLevel.HIGH
    assert classify_risk_score(80) == RiskLevel.CRITICAL
    assert classify_risk_score(100) == RiskLevel.CRITICAL


def test_clean_url_low_risk_and_no_false_guarantee() -> None:
    parsed = parse_url("https://example.com/")
    ua = analyze_url_structure(parsed)
    off = verify_official_website(parsed)
    phish = detect_phishing(parsed, ua, off)
    ti = ThreatCheckResult(
        overall_status=CheckStatus.CLEAN,
        sources_checked=[
            ThreatIntelSourceResult(source="URLhaus", status=CheckStatus.CLEAN, summary="Not listed"),
            ThreatIntelSourceResult(source="OpenPhish", status=CheckStatus.CLEAN, summary="Not listed"),
        ],
        clean_sources=["URLhaus", "OpenPhish"],
    )
    di = DomainIntelResult(
        status=CheckStatus.CLEAN,
        domain="example.com",
        dns=DNSResult(status=CheckStatus.CLEAN, domain="example.com", all_ips=["93.184.216.34"]),
        domain_age_days=5000,
    )
    ssl_res = SSLResult(status=CheckStatus.CLEAN, https_available=True, is_valid=True, hostname_match=True)
    redir = RedirectAnalysisResult(status=CheckStatus.CLEAN, summary="NO SUSPICIOUS REDIRECT")

    risk = calculate_risk_score(parsed, ua, phish, ti, redir, di, ssl_res, off)
    assert risk.score < 20
    assert risk.classification == RiskLevel.LOW
    assert any("does not guarantee" in r.lower() for r in risk.recommended_actions)


def test_verified_threat_intel_outranks_heuristics() -> None:
    parsed = parse_url("https://clean-looking-name.example/download")
    ua = analyze_url_structure(parsed)
    off = OfficialVerificationResult(status="UNKNOWN", is_official=False)
    phish = detect_phishing(parsed, ua, off)
    ti = ThreatCheckResult(
        overall_status=CheckStatus.MALICIOUS,
        sources_checked=[
            ThreatIntelSourceResult(source="URLhaus", status=CheckStatus.MALICIOUS, summary="Malware payload"),
        ],
        malicious_sources=["URLhaus"],
    )
    di = DomainIntelResult(status=CheckStatus.CLEAN, domain="clean-looking-name.example")
    ssl_res = SSLResult(status=CheckStatus.CLEAN, https_available=True, is_valid=True, hostname_match=True)
    redir = RedirectAnalysisResult(status=CheckStatus.CLEAN, summary="NO SUSPICIOUS REDIRECT")

    risk = calculate_risk_score(parsed, ua, phish, ti, redir, di, ssl_res, off)
    assert risk.score >= 60
    assert risk.classification in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_new_domain_alone_is_not_automatically_critical() -> None:
    parsed = parse_url("https://freshstartup.example/")
    ua = analyze_url_structure(parsed)
    off = verify_official_website(parsed)
    phish = detect_phishing(parsed, ua, off)
    ti = ThreatCheckResult(overall_status=CheckStatus.CLEAN, clean_sources=["OpenPhish"])
    di = DomainIntelResult(
        status=CheckStatus.SUSPICIOUS,
        domain="freshstartup.example",
        dns=DNSResult(status=CheckStatus.CLEAN, domain="freshstartup.example", all_ips=["93.184.216.34"]),
        domain_age_days=5,
    )
    ssl_res = SSLResult(status=CheckStatus.CLEAN, https_available=True, is_valid=True, hostname_match=True)
    redir = RedirectAnalysisResult(status=CheckStatus.CLEAN, summary="NO SUSPICIOUS REDIRECT")

    risk = calculate_risk_score(parsed, ua, phish, ti, redir, di, ssl_res, off)
    assert risk.score < 40
    assert risk.classification in (RiskLevel.LOW, RiskLevel.MODERATE)


def test_ssrf_internal_target_high_or_critical_risk() -> None:
    parsed = parse_url("http://169.254.169.254/latest/meta-data/")
    ua = analyze_url_structure(parsed)
    off = verify_official_website(parsed)
    phish = detect_phishing(parsed, ua, off)
    ti = ThreatCheckResult(overall_status=CheckStatus.SKIPPED)
    di = DomainIntelResult(status=CheckStatus.BLOCKED, domain="169.254.169.254")
    ssl_res = SSLResult(status=CheckStatus.BLOCKED)
    redir = RedirectAnalysisResult(status=CheckStatus.BLOCKED, ssrf_blocked=True)

    risk = calculate_risk_score(parsed, ua, phish, ti, redir, di, ssl_res, off)
    assert risk.score >= 80
    assert risk.classification == RiskLevel.CRITICAL
