"""VirusTotal API v3 threat intelligence client for LINKGUARD."""

from __future__ import annotations

import base64

import httpx

from config import LinkGuardConfig
from core.models import CheckStatus, ThreatIntelSourceResult
from utils.helpers import TTLCache, retry_async
from utils.logger import sanitize_log_text

VT_URL_ENDPOINT = "https://www.virustotal.com/api/v3/urls/"


def compute_virustotal_url_id(url: str) -> str:
    """Encode URL into VirusTotal v3 base64url identifier (no padding)."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


async def query_virustotal(
    url: str,
    config: LinkGuardConfig,
    cache: TTLCache | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ThreatIntelSourceResult:
    """Perform read-only VirusTotal v3 URL reputation lookup if API key is configured.

    Uses GET /urls/{id} rather than POST submission so unseen URLs are not
    uploaded publicly without explicit user action.
    """
    api_key = config.vt_api_key
    if not api_key:
        return ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.UNAVAILABLE,
            summary="Optional VT_API_KEY not configured; check skipped.",
        )

    cache_key = f"vt:{url}"
    if cache is not None:
        cached = cache.get(cache_key)
        if isinstance(cached, ThreatIntelSourceResult):
            return cached

    url_id = compute_virustotal_url_id(url)
    endpoint = f"{VT_URL_ENDPOINT}{url_id}"

    async def _do_request() -> httpx.Response:
        client_kwargs: dict = {"timeout": config.request_timeout}
        if transport is not None:
            client_kwargs["transport"] = transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            return await client.get(
                endpoint,
                headers={"x-apikey": api_key, "User-Agent": config.user_agent},
            )

    try:
        resp = await retry_async(_do_request, retries=config.retry_count)
    except Exception as exc:
        return ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.ERROR,
            summary=f"VirusTotal request failed: {sanitize_log_text(str(exc))}",
        )

    if resp.status_code == 404:
        return ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.UNKNOWN,
            summary="URL not found in VirusTotal dataset (never scanned previously).",
        )
    if resp.status_code in (401, 403):
        return ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.ERROR,
            summary=f"VirusTotal API key unauthorized or forbidden (HTTP {resp.status_code}).",
        )
    if resp.status_code == 429:
        return ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.UNAVAILABLE,
            summary="VirusTotal API rate limit exceeded.",
        )
    if resp.status_code >= 500:
        return ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.UNAVAILABLE,
            summary=f"VirusTotal unavailable (HTTP {resp.status_code}).",
        )

    try:
        data = resp.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    except (ValueError, AttributeError):
        return ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.ERROR,
            summary="Unexpected JSON structure from VirusTotal.",
        )

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    undetected = int(stats.get("undetected", 0))
    ref = f"https://www.virustotal.com/gui/url/{url_id}"

    if malicious > 0:
        result = ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.MALICIOUS,
            summary=f"{malicious} engine(s) flagged malicious, {suspicious} suspicious (of {malicious + suspicious + harmless + undetected}).",
            threat_type="malicious_url",
            reference=ref,
            details=stats,
        )
    elif suspicious > 0:
        result = ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.SUSPICIOUS,
            summary=f"{suspicious} engine(s) flagged suspicious, 0 malicious.",
            threat_type="suspicious_url",
            reference=ref,
            details=stats,
        )
    elif harmless > 0 or undetected > 0:
        result = ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.CLEAN,
            summary=f"0/{malicious + suspicious + harmless + undetected} engines flagged malicious ({harmless} harmless).",
            reference=ref,
            details=stats,
        )
    else:
        result = ThreatIntelSourceResult(
            source="VirusTotal",
            status=CheckStatus.UNKNOWN,
            summary="No vendor verdicts available in VirusTotal record.",
            reference=ref,
        )

    if cache is not None:
        cache.set(cache_key, result)
    return result
