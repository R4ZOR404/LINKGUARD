"""Official website verification and brand impersonation checker for LINKGUARD."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from config import OFFICIAL_DOMAINS_FILE
from core.models import OfficialVerificationResult, ParsedURL
from utils.helpers import damerau_levenshtein, normalize_confusables


@dataclass(frozen=True)
class OfficialEntity:
    """Verified entity entry from local official_domains.json."""

    id: str
    name: str
    category: str
    country: str
    official_domains: tuple[str, ...]
    brand_keywords: tuple[str, ...]
    official_reference: str


@lru_cache(maxsize=4)
def load_official_entities(db_path: Path = OFFICIAL_DOMAINS_FILE) -> tuple[OfficialEntity, ...]:
    """Load verified official domain entities from local JSON database."""
    if not db_path.exists():
        return ()
    try:
        raw = json.loads(db_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ()

    entities: list[OfficialEntity] = []
    for item in raw.get("entities", []):
        if not isinstance(item, dict):
            continue
        entities.append(
            OfficialEntity(
                id=str(item.get("id", "")).lower(),
                name=str(item.get("name", "")),
                category=str(item.get("category", "")),
                country=str(item.get("country", "")),
                official_domains=tuple(
                    d.lower().strip() for d in item.get("official_domains", []) if d
                ),
                brand_keywords=tuple(
                    k.lower().strip() for k in item.get("brand_keywords", []) if k
                ),
                official_reference=str(item.get("official_reference", "")),
            )
        )
    return tuple(entities)


def _domain_matches_official(host: str, registered_domain: str, official_domain: str) -> bool:
    """Check exact apex/registered match or valid subdomain of an official domain."""
    host = host.lower()
    registered_domain = registered_domain.lower()
    official_domain = official_domain.lower()
    return (
        registered_domain == official_domain
        or host == official_domain
        or host.endswith("." + official_domain)
    )


def _find_claimed_entity(
    claimed_name: str, entities: tuple[OfficialEntity, ...]
) -> OfficialEntity | None:
    query = claimed_name.strip().lower()
    if not query:
        return None
    for entity in entities:
        if (
            query == entity.id
            or query in entity.name.lower()
            or any(query == kw for kw in entity.brand_keywords)
            or any(query == dom for dom in entity.official_domains)
        ):
            return entity
    return None


def _extract_sld(domain: str) -> str:
    """Return primary second-level label (e.g. 'paypal' from 'paypal.com')."""
    if not domain:
        return ""
    return domain.split(".", 1)[0].lower()


def verify_official_website(
    parsed: ParsedURL,
    claimed_entity: str | None = None,
    db_path: Path = OFFICIAL_DOMAINS_FILE,
) -> OfficialVerificationResult:
    """Verify whether a URL belongs to a verified official domain.

    Domains absent from the local verified registry return UNKNOWN (not FAKE),
    unless clear brand impersonation or a mismatched claim is detected.
    """
    entities = load_official_entities(db_path)
    host = parsed.ascii_hostname
    reg_dom = parsed.registered_domain

    # 1. If user explicitly claimed an organization, verify directly against it
    if claimed_entity:
        claimed = _find_claimed_entity(claimed_entity, entities)
        if claimed:
            for off_dom in claimed.official_domains:
                if _domain_matches_official(host, reg_dom, off_dom):
                    status = "OFFICIAL" if parsed.scheme == "https" else "OFFICIAL_INSECURE_HTTP"
                    return OfficialVerificationResult(
                        status=status,
                        is_official=True,
                        entity_name=claimed.name,
                        category=claimed.category,
                        country=claimed.country,
                        matched_domain=off_dom,
                        claimed_entity=claimed_entity,
                        official_domains=list(claimed.official_domains),
                        official_reference=claimed.official_reference,
                        reason=(
                            f"Domain '{host}' matches verified official domain '{off_dom}' for {claimed.name}."
                            if status == "OFFICIAL"
                            else f"Domain matches {claimed.name}, but uses unencrypted HTTP instead of HTTPS."
                        ),
                    )
            return OfficialVerificationResult(
                status="IMPERSONATION_SUSPECTED",
                is_official=False,
                entity_name=claimed.name,
                category=claimed.category,
                country=claimed.country,
                matched_domain="",
                claimed_entity=claimed_entity,
                official_domains=list(claimed.official_domains),
                official_reference=claimed.official_reference,
                reason=(
                    f"URL domain '{reg_dom or host}' does NOT match verified official domains "
                    f"of {claimed.name}: {', '.join(claimed.official_domains)}."
                ),
            )

    # 2. Exact match against all known official domains
    for entity in entities:
        for off_dom in entity.official_domains:
            if _domain_matches_official(host, reg_dom, off_dom):
                status = "OFFICIAL" if parsed.scheme == "https" else "OFFICIAL_INSECURE_HTTP"
                return OfficialVerificationResult(
                    status=status,
                    is_official=True,
                    entity_name=entity.name,
                    category=entity.category,
                    country=entity.country,
                    matched_domain=off_dom,
                    official_domains=list(entity.official_domains),
                    official_reference=entity.official_reference,
                    reason=(
                        f"Verified official domain for {entity.name} ({off_dom})."
                        if status == "OFFICIAL"
                        else f"Official domain for {entity.name}, but accessed over insecure HTTP."
                    ),
                )

    # 3. Check for brand impersonation (only when not an official domain)
    if not parsed.is_ip_host and reg_dom:
        unicode_host = parsed.unicode_hostname
        sld_raw = _extract_sld(reg_dom)
        sld_unicode = _extract_sld(unicode_host)
        sld_skeleton = normalize_confusables(sld_unicode)
        sub_skeleton = normalize_confusables(parsed.subdomain)

        for entity in entities:
            # Check deceptive official domain or brand keyword inside subdomain
            for off_dom in entity.official_domains:
                if off_dom in host and not _domain_matches_official(host, reg_dom, off_dom):
                    return OfficialVerificationResult(
                        status="IMPERSONATION_SUSPECTED",
                        is_official=False,
                        entity_name=entity.name,
                        category=entity.category,
                        country=entity.country,
                        official_domains=list(entity.official_domains),
                        official_reference=entity.official_reference,
                        reason=(
                            f"Deceptive hostname '{host}' embeds official domain '{off_dom}' "
                            f"under unrelated domain '{reg_dom}'."
                        ),
                    )

            for kw in entity.brand_keywords:
                if len(kw) < 3:
                    continue
                # Brand keyword embedded in subdomain (e.g. bca.verify-login.xyz)
                if len(kw) >= 4 and kw in sub_skeleton.split("."):
                    return OfficialVerificationResult(
                        status="IMPERSONATION_SUSPECTED",
                        is_official=False,
                        entity_name=entity.name,
                        category=entity.category,
                        country=entity.country,
                        official_domains=list(entity.official_domains),
                        official_reference=entity.official_reference,
                        reason=(
                            f"Subdomain uses brand keyword '{kw}' ({entity.name}) "
                            f"while registered domain is '{reg_dom}'."
                        ),
                    )
                # Brand keyword concatenated inside SLD with hyphens/extra words (e.g. paypal-login)
                if len(kw) >= 4 and (kw in sld_skeleton) and sld_raw != kw:
                    return OfficialVerificationResult(
                        status="IMPERSONATION_SUSPECTED",
                        is_official=False,
                        entity_name=entity.name,
                        category=entity.category,
                        country=entity.country,
                        official_domains=list(entity.official_domains),
                        official_reference=entity.official_reference,
                        reason=(
                            f"Domain '{reg_dom}' mimics {entity.name} keyword '{kw}' "
                            f"but is not in official domains ({', '.join(entity.official_domains)})."
                        ),
                    )
                # Homoglyph / typosquatting match against brand keyword
                if len(kw) >= 5:
                    if sld_skeleton == kw:
                        return OfficialVerificationResult(
                            status="IMPERSONATION_SUSPECTED",
                            is_official=False,
                            entity_name=entity.name,
                            category=entity.category,
                            country=entity.country,
                            official_domains=list(entity.official_domains),
                            official_reference=entity.official_reference,
                            reason=(
                                f"Homoglyph/confusable lookalike detected: '{sld_unicode}' "
                                f"resembles {entity.name} ('{kw}')."
                            ),
                        )
                    dist = damerau_levenshtein(sld_skeleton, kw)
                    if 1 <= dist <= (1 if len(kw) <= 6 else 2):
                        return OfficialVerificationResult(
                            status="IMPERSONATION_SUSPECTED",
                            is_official=False,
                            entity_name=entity.name,
                            category=entity.category,
                            country=entity.country,
                            official_domains=list(entity.official_domains),
                            official_reference=entity.official_reference,
                            reason=(
                                f"Possible typosquatting of {entity.name}: '{reg_dom}' "
                                f"is edit distance {dist} from '{kw}'."
                            ),
                        )

    # 4. Not found in local DB -> explicitly UNKNOWN (never FAKE by default)
    return OfficialVerificationResult(
        status="UNKNOWN",
        is_official=False,
        claimed_entity=claimed_entity or "",
        reason=(
            "Domain is not listed in LINKGUARD's verified official domain registry. "
            "UNKNOWN does not mean malicious or fake; verify directly with the organization."
        ),
    )
