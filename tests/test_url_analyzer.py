"""Unit tests for URL structure analyzer, official checker, and phishing detector."""

from __future__ import annotations

from core.models import CheckStatus
from core.official_checker import verify_official_website
from core.phishing_detector import detect_phishing
from core.url_analyzer import analyze_url_structure
from core.url_parser import parse_url


def test_analyze_normal_https_url() -> None:
    parsed = parse_url("https://example.com/")
    res = analyze_url_structure(parsed)
    assert res.status == "VALID"
    assert res.is_https is True
    assert res.severity_points == 0


def test_analyze_plain_http_and_uncommon_port_and_ip() -> None:
    parsed = parse_url("http://185.220.101.1:8080/drop/payload.exe?redirect=https://evil.xyz")
    res = analyze_url_structure(parsed)
    assert res.is_https is False
    assert res.uses_ip_address is True
    assert res.uncommon_port is True
    assert res.suspicious_extension == ".exe"
    assert "redirect" in res.suspicious_params
    assert res.status == "SUSPICIOUS"
    assert res.severity_points >= 35


def test_analyze_mixed_script_homograph_and_credentials() -> None:
    parsed = parse_url("https://user:pass@\u0430pple.com/login%2520check")
    res = analyze_url_structure(parsed)
    assert res.has_credentials_in_url is True
    assert res.has_mixed_scripts is True
    assert res.excessive_encoding is True
    assert res.status == "SUSPICIOUS"


def test_official_website_verification_states() -> None:
    # Verified official domain
    bca_official = verify_official_website(parse_url("https://www.bca.co.id/id/individu"))
    assert bca_official.status == "OFFICIAL"
    assert bca_official.is_official is True

    # Unknown domain -> must return UNKNOWN, never FAKE
    unknown = verify_official_website(parse_url("https://example.com/"))
    assert unknown.status == "UNKNOWN"
    assert unknown.is_official is False

    # Impersonating domain -> IMPERSONATION_SUSPECTED
    fake_bca = verify_official_website(parse_url("https://klikbca-verify-login.xyz/"))
    assert fake_bca.status == "IMPERSONATION_SUSPECTED"
    assert fake_bca.is_official is False


def test_phishing_detector_flags_typosquatting_and_keywords() -> None:
    parsed = parse_url("https://paypa1-security-login.xyz/verify-account")
    analysis = analyze_url_structure(parsed)
    official = verify_official_website(parsed)
    phish = detect_phishing(parsed, analysis, official)
    assert phish.status == CheckStatus.SUSPICIOUS
    assert phish.severity_points >= 30
    assert any(kw in phish.suspicious_keywords for kw in ("login", "verify", "account", "security"))
