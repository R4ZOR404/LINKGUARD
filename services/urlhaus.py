"""abuse.ch URLhaus threat intelligence client for LINKGUARD."""

from __future__ import annotations

import httpx

from config import LinkGuardConfig
from core.models import CheckStatus, ThreatIntelSourceResult
from utils.helpers import TTLCache, retry_async
from utils.logger import sanitize_log_text

URLHAUS_URL_API = "https://urlhaus-api.abuse.ch/v1/url/"


async def query_urlhaus(
    url: str,
    config: LinkGuardConfig,
    cache: TTLCache | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ThreatIntelSourceResult:
    """Check whether a public URL is listed in abuse.ch URLhaus."""
    cache_key = f"urlhaus:{url}"
    if cache is not None:
        cached = cache.get(cache_key)
        if isinstance(cached, ThreatIntelSourceResult):
            return cached

    headers: dict[str, str] = {"User-Agent": config.user_agent}
    if config.urlhaus_auth_key:
        headers["Auth-Key"] = config.urlhaus_auth_key

    async def _do_request() -> httpx.Response:
        client_kwargs: dict = {"timeout": config.request_timeout}
        if transport is not None:
            client_kwargs["transport"] = transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            return await client.post(
                URLHAUS_URL_API,
                data={"url": url},
                headers=headers,
            )

    try:
        resp = await retry_async(_do_request, retries=config.retry_count)
    except Exception as exc:
        return ThreatIntelSourceResult(
            source="URLhaus",
            status=CheckStatus.ERROR,
            summary=f"URLhaus query failed: {sanitize_log_text(str(exc))}",
        )

    if resp.status_code in (401, 403):
        return ThreatIntelSourceResult(
            source="URLhaus",
            status=CheckStatus.UNAVAILABLE,
            summary="URLhaus API requires an Auth-Key (set optional URLHAUS_AUTH_KEY in .env).",
        )

    if resp.status_code >= 500:
        return ThreatIntelSourceResult(
            source="URLhaus",
            status=CheckStatus.UNAVAILABLE,
            summary=f"URLhaus service unavailable (HTTP {resp.status_code}).",
        )

    try:
        data = resp.json()
    except ValueError:
        return ThreatIntelSourceResult(
            source="URLhaus",
            status=CheckStatus.ERROR,
            summary="Invalid JSON response returned by URLhaus.",
        )

    q_status = str(data.get("query_status", "")).lower()
    if q_status == "ok":
        threat = str(data.get("threat", "malware"))
        tags = [str(t) for t in (data.get("tags") or []) if t]
        ref = str(data.get("urlhaus_reference", ""))
        url_status = str(data.get("url_status", "unknown"))
        result = ThreatIntelSourceResult(
            source="URLhaus",
            status=CheckStatus.MALICIOUS,
            summary=f"Listed in URLhaus ({threat}, status: {url_status})",
            threat_type=threat,
            tags=tags,
            reference=ref,
            details={"url_status": url_status, "id": data.get("id")},
        )
    elif q_status == "no_results":
        result = ThreatIntelSourceResult(
            source="URLhaus",
            status=CheckStatus.CLEAN,
            summary="Not found in URLhaus malware database (does not guarantee complete safety).",
        )
    else:
        result = ThreatIntelSourceResult(
            source="URLhaus",
            status=CheckStatus.UNKNOWN,
            summary=f"URLhaus returned status: {q_status or 'unknown'}",
        )

    if cache is not None and result.status in (CheckStatus.MALICIOUS, CheckStatus.CLEAN):
        cache.set(cache_key, result)
    return result
