"""Phishing, typosquatting, and deceptive URL pattern detector for LINKGUARD."""

from __future__ import annotations

import re

from core.models import (
    CheckStatus,
    OfficialVerificationResult,
    ParsedURL,
    PhishingResult,
    URLAnalysisResult,
)
from core.official_checker import load_official_entities
from utils.helpers import (
    SUSPICIOUS_TLDS,
    damerau_levenshtein,
    normalize_confusables,
    similarity_ratio,
)

PHISHING_KEYWORDS: set[str] = {
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "security",
    "confirm",
    "wallet",
    "banking",
    "suspend",
    "suspended",
    "locked",
    "urgent",
    "otp",
    "kyc",
    "claim",
    "reward",
    "bonus",
    "reset",
    "password",
    "billing",
    "invoice",
    "recover",
    "auth",
    "authenticate",
    "unlock",
    "webscr",
}

_EMAIL_IN_QUERY_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")


def detect_phishing(
    parsed: ParsedURL,
    url_analysis: URLAnalysisResult,
    official: OfficialVerificationResult,
) -> PhishingResult:
    """Analyze URL, domain similarity, keywords, and deceptive structure for phishing."""
    indicators: list[str] = []
    suspicious_keywords: list[str] = []
    deceptive_subdomains: list[str] = []
    matched_brand = ""
    matched_official_domain = ""
    lookalike_type = ""
    similarity_score = 0.0
    suspicious_tld = ""
    points = 0

    # If official domain verified over HTTPS, only inspect extreme query anomalies
    if official.is_official and official.status == "OFFICIAL":
        return PhishingResult(
            status=CheckStatus.CLEAN,
            matched_brand=official.entity_name,
            matched_official_domain=official.matched_domain,
            indicators=[],
            severity_points=0,
        )

    host = parsed.ascii_hostname
    reg_dom = parsed.registered_domain
    unicode_sld = parsed.unicode_hostname.split(".", 1)[0].lower() if not parsed.is_ip_host else ""
    skeleton_sld = normalize_confusables(unicode_sld)

    # 1. Official impersonation finding
    if official.status == "IMPERSONATION_SUSPECTED":
        matched_brand = official.entity_name
        matched_official_domain = ", ".join(official.official_domains[:2])
        lookalike_type = "Brand Impersonation / Lookalike"
        indicators.append(official.reason)
        points += 35

    # 2. Check typosquatting & confusable similarity against official domain SLDs
    if not parsed.is_ip_host and reg_dom:
        entities = load_official_entities()
        best_ratio = 0.0
        for entity in entities:
            for off_dom in entity.official_domains:
                off_sld = off_dom.split(".", 1)[0].lower()
                if len(off_sld) < 4:
                    continue
                if reg_dom == off_dom or host.endswith("." + off_dom):
                    continue
                dist = damerau_levenshtein(skeleton_sld, off_sld)
                ratio = similarity_ratio(skeleton_sld, off_sld)
                if skeleton_sld == off_sld:
                    matched_brand = matched_brand or entity.name
                    matched_official_domain = matched_official_domain or off_dom
                    lookalike_type = "Homograph / Confusable Domain"
                    best_ratio = 1.0
                elif dist <= (1 if len(off_sld) <= 6 else 2) and ratio >= 0.72:
                    if ratio > best_ratio:
                        best_ratio = ratio
                        matched_brand = matched_brand or entity.name
                        matched_official_domain = matched_official_domain or off_dom
                        lookalike_type = lookalike_type or "Typosquatting"
        similarity_score = round(best_ratio, 3)
        if similarity_score >= 0.72 and official.status != "IMPERSONATION_SUSPECTED":
            indicators.append(
                f"Domain '{reg_dom}' closely resembles official domain '{matched_official_domain}' "
                f"(similarity: {similarity_score:.0%}, type: {lookalike_type})"
            )
            points += 30

    # 3. Phishing keywords in hostname, subdomain, and path
    tokens_domain = set(re.split(r"[^a-z0-9]+", f"{parsed.subdomain}.{reg_dom}".lower()))
    tokens_path = set(re.split(r"[^a-z0-9]+", parsed.path.lower()))
    all_tokens = tokens_domain | tokens_path
    found_kw = sorted(kw for kw in PHISHING_KEYWORDS if kw in all_tokens)
    if found_kw:
        suspicious_keywords = found_kw
        domain_kw = [kw for kw in found_kw if kw in tokens_domain]
        if domain_kw:
            indicators.append(
                f"Sensitive phishing-related keywords in domain/subdomain: {', '.join(domain_kw)}"
            )
            points += min(20, 8 * len(domain_kw))
        else:
            indicators.append(
                f"Login/verification keywords in URL path: {', '.join(found_kw)}"
            )
            points += min(10, 4 * len(found_kw))

    # 4. Deceptive subdomain checks (e.g., www.paypal.com.evil.xyz or secure-login.bank.xyz)
    if parsed.subdomain:
        sub_lower = parsed.subdomain.lower()
        if any(tag in sub_lower.split(".") for tag in ("com", "org", "net", "co", "id", "go")):
            deceptive_subdomains.append(parsed.subdomain)
            indicators.append(
                f"Deceptive subdomain embeds domain-like labels ('{parsed.subdomain}')"
            )
            points += 18
        elif any(kw in sub_lower for kw in ("login", "verify", "secure", "account", "auth")):
            deceptive_subdomains.append(parsed.subdomain)

    # 5. Suspicious / abused TLD
    if parsed.tld in SUSPICIOUS_TLDS:
        suspicious_tld = parsed.tld
        indicators.append(f"Uses high-abuse / low-cost TLD (.{parsed.tld})")
        points += 8

    # 6. Structural phishing amplifiers
    if url_analysis.has_credentials_in_url:
        indicators.append("Credential-in-URL '@' obfuscation commonly used in phishing")
        points += 20
    if url_analysis.has_mixed_scripts:
        indicators.append("Mixed Unicode script characters indicate possible homograph phishing")
        points += 20
    if parsed.is_ip_host and found_kw:
        indicators.append("Login/verification page hosted directly on raw IP address")
        points += 18
    if _EMAIL_IN_QUERY_RE.search(parsed.query):
        indicators.append("Email address pre-filled in URL query string (targeted phishing pattern)")
        points += 8

    status = CheckStatus.SUSPICIOUS if points >= 18 else CheckStatus.CLEAN

    return PhishingResult(
        status=status,
        matched_brand=matched_brand,
        matched_official_domain=matched_official_domain,
        lookalike_type=lookalike_type,
        similarity_score=similarity_score,
        suspicious_keywords=suspicious_keywords,
        deceptive_subdomains=deceptive_subdomains,
        suspicious_tld=suspicious_tld,
        indicators=indicators,
        severity_points=min(points, 55),
    )
