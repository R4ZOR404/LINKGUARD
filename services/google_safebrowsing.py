"""Google Safe Browsing API v4 threat intelligence client for LINKGUARD."""

from __future__ import annotations

import httpx

from config import APP_NAME, VERSION, LinkGuardConfig
from core.models import CheckStatus, ThreatIntelSourceResult
from utils.helpers import TTLCache, retry_async
from utils.logger import sanitize_log_text

GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


async def query_google_safebrowsing(
    url: str,
    config: LinkGuardConfig,
    cache: TTLCache | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ThreatIntelSourceResult:
    """Query Google Safe Browsing API v4 if an optional API key is configured."""
    api_key = config.gsb_api_key
    if not api_key:
        return ThreatIntelSourceResult(
            source="Google Safe Browsing",
            status=CheckStatus.UNAVAILABLE,
            summary="Optional GSB_API_KEY not configured; check skipped.",
        )

    cache_key = f"gsb:{url}"
    if cache is not None:
        cached = cache.get(cache_key)
        if isinstance(cached, ThreatIntelSourceResult):
            return cached

    payload = {
        "client": {"clientId": APP_NAME.lower(), "clientVersion": VERSION},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    async def _do_request() -> httpx.Response:
        client_kwargs: dict = {"timeout": config.request_timeout}
        if transport is not None:
            client_kwargs["transport"] = transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            return await client.post(
                GSB_ENDPOINT,
                params={"key": api_key},
                json=payload,
                headers={"User-Agent": config.user_agent},
            )

    try:
        resp = await retry_async(_do_request, retries=config.retry_count)
    except Exception as exc:
        return ThreatIntelSourceResult(
            source="Google Safe Browsing",
            status=CheckStatus.ERROR,
            summary=f"Google Safe Browsing request failed: {sanitize_log_text(str(exc))}",
        )

    if resp.status_code in (400, 401, 403):
        return ThreatIntelSourceResult(
            source="Google Safe Browsing",
            status=CheckStatus.ERROR,
            summary=f"Google Safe Browsing rejected request or API key (HTTP {resp.status_code}).",
        )
    if resp.status_code >= 500:
        return ThreatIntelSourceResult(
            source="Google Safe Browsing",
            status=CheckStatus.UNAVAILABLE,
            summary=f"Google Safe Browsing unavailable (HTTP {resp.status_code}).",
        )

    try:
        data = resp.json()
    except ValueError:
        return ThreatIntelSourceResult(
            source="Google Safe Browsing",
            status=CheckStatus.ERROR,
            summary="Invalid JSON response from Google Safe Browsing.",
        )

    matches = data.get("matches", [])
    if matches:
        threat_types = sorted({str(m.get("threatType", "THREAT")) for m in matches})
        result = ThreatIntelSourceResult(
            source="Google Safe Browsing",
            status=CheckStatus.MALICIOUS,
            summary=f"Threat match reported: {', '.join(threat_types)}",
            threat_type=", ".join(threat_types),
            tags=[t.lower() for t in threat_types],
            reference="https://transparencyreport.google.com/safe-browsing/search",
            details={"match_count": len(matches)},
        )
    else:
        result = ThreatIntelSourceResult(
            source="Google Safe Browsing",
            status=CheckStatus.CLEAN,
            summary="No threat match found in Google Safe Browsing.",
        )

    if cache is not None:
        cache.set(cache_key, result)
    return result
