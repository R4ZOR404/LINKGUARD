"""Domain intelligence module combining DNS and RDAP lookups for LINKGUARD."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from config import LinkGuardConfig
from core.dns_checker import check_dns
from core.models import CheckStatus, DNSResult, DomainIntelResult, ParsedURL
from utils.helpers import TTLCache, retry_async

RDAP_BASE_URL = "https://rdap.org/domain/"


def _parse_iso_datetime(date_str: str) -> datetime | None:
    if not date_str:
        return None
    normalized = date_str.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _extract_registrar(entities: list[dict[str, Any]]) -> str:
    for entity in entities:
        roles = [str(r).lower() for r in entity.get("roles", [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    return str(prop[3]).strip()
        handle = entity.get("handle")
        if handle:
            return str(handle)
    return ""


async def fetch_rdap_info(
    registered_domain: str,
    config: LinkGuardConfig,
    cache: TTLCache | None = None,
) -> dict[str, Any]:
    """Query public RDAP directory for domain registration details."""
    cache_key = f"rdap:{registered_domain}"
    if cache is not None:
        cached = cache.get(cache_key)
        if isinstance(cached, dict):
            return cached

    url = f"{RDAP_BASE_URL}{registered_domain}"

    async def _do_request() -> dict[str, Any]:
        async with httpx.AsyncClient(
            timeout=config.request_timeout,
            follow_redirects=True,
            headers={"User-Agent": config.user_agent, "Accept": "application/rdap+json, application/json"},
        ) as client:
            resp = await client.get(url)
            if resp.status_code == 404:
                return {"_not_found": True}
            resp.raise_for_status()
            return resp.json()

    data = await retry_async(_do_request, retries=config.retry_count)
    if cache is not None and not data.get("_not_found"):
        cache.set(cache_key, data)
    return data


async def gather_domain_intel(
    parsed: ParsedURL,
    config: LinkGuardConfig,
    cache: TTLCache | None = None,
) -> DomainIntelResult:
    """Collect DNS records and RDAP registration intelligence for a parsed URL."""
    target_host = parsed.ascii_hostname
    dns_res = (
        await check_dns(target_host, timeout=config.request_timeout, cache=cache)
        if config.enable_dns
        else DNSResult(status=CheckStatus.SKIPPED, domain=target_host)
    )

    indicators: list[str] = []
    if dns_res.has_private_ip:
        indicators.append(f"DNS resolved to internal/restricted IP: {dns_res.private_ip_reason}")
    elif dns_res.status == CheckStatus.ERROR:
        indicators.append(dns_res.error or "DNS resolution failed")

    if parsed.is_ip_host or parsed.is_internal_target or not parsed.registered_domain:
        note = (
            "RDAP skipped for internal/local hostname."
            if parsed.is_internal_target
            else "RDAP applies to domain names, not raw IP hosts."
        )
        return DomainIntelResult(
            status=dns_res.status,
            domain=parsed.registered_domain or target_host,
            dns=dns_res,
            indicators=indicators + [note],
        )

    if not config.enable_rdap:
        return DomainIntelResult(
            status=dns_res.status,
            domain=parsed.registered_domain,
            dns=dns_res,
            indicators=indicators,
        )

    registrar = ""
    creation_date = ""
    expiration_date = ""
    updated_date = ""
    domain_age_days: int | None = None
    rdap_status: list[str] = []
    rdap_nameservers: list[str] = []
    rdap_error = ""

    try:
        rdap = await fetch_rdap_info(parsed.registered_domain, config, cache=cache)
        if rdap.get("_not_found"):
            rdap_error = "Domain record not found in RDAP directory."
        else:
            registrar = _extract_registrar(rdap.get("entities", []))
            rdap_status = [str(s) for s in rdap.get("status", [])]
            rdap_nameservers = [
                str(ns.get("ldhName", "")).lower().rstrip(".")
                for ns in rdap.get("nameservers", [])
                if ns.get("ldhName")
            ]
            for ev in rdap.get("events", []):
                action = str(ev.get("eventAction", "")).lower()
                date_val = str(ev.get("eventDate", ""))
                if action == "registration" and not creation_date:
                    creation_date = date_val
                elif action == "expiration" and not expiration_date:
                    expiration_date = date_val
                elif action in ("last changed", "last update of rdap database") and not updated_date:
                    updated_date = date_val

            created_dt = _parse_iso_datetime(creation_date)
            if created_dt is not None:
                age = (datetime.now(timezone.utc) - created_dt).days
                domain_age_days = max(0, age)
                if domain_age_days < 30:
                    indicators.append(
                        f"Newly registered domain ({domain_age_days} days old) — higher caution indicator, not standalone proof."
                    )
                elif domain_age_days < 90:
                    indicators.append(
                        f"Recently registered domain ({domain_age_days} days old)."
                    )
    except Exception as exc:
        rdap_error = f"RDAP lookup failed or unavailable: {exc}"

    overall_status = dns_res.status
    if overall_status == CheckStatus.CLEAN and domain_age_days is not None and domain_age_days < 30:
        overall_status = CheckStatus.SUSPICIOUS

    return DomainIntelResult(
        status=overall_status,
        domain=parsed.registered_domain,
        dns=dns_res,
        registrar=registrar,
        creation_date=creation_date,
        expiration_date=expiration_date,
        updated_date=updated_date,
        domain_age_days=domain_age_days,
        rdap_status=rdap_status,
        rdap_nameservers=rdap_nameservers,
        rdap_source="RDAP (rdap.org)",
        indicators=indicators,
        error=rdap_error,
    )
