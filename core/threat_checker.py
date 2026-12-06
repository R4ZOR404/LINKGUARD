"""Multi-source threat intelligence orchestrator with privacy guards for LINKGUARD."""

from __future__ import annotations

import asyncio

from config import LinkGuardConfig
from core.models import (
    CheckStatus,
    ParsedURL,
    ThreatCheckResult,
    ThreatIntelSourceResult,
)
from services.google_safebrowsing import query_google_safebrowsing
from services.openphish import query_openphish
from services.urlhaus import query_urlhaus
from services.virustotal import query_virustotal
from utils.helpers import TTLCache
from utils.validator import sanitize_url_for_external_api


async def check_threat_intelligence(
    parsed: ParsedURL,
    config: LinkGuardConfig,
    cache: TTLCache | None = None,
) -> ThreatCheckResult:
    """Query configured threat intelligence sources with strict privacy protections.

    - Never submits private/internal/localhost URLs to third-party APIs.
    - Strips embedded credentials and redacts sensitive query tokens before outbound API calls.
    """
    privacy_notes: list[str] = []

    if parsed.is_internal_target:
        msg = f"Private/internal target skipped from third-party threat lookups ({parsed.internal_reason})."
        return ThreatCheckResult(
            overall_status=CheckStatus.SKIPPED,
            sources_checked=[
                ThreatIntelSourceResult(
                    source="Privacy Guard",
                    status=CheckStatus.SKIPPED,
                    summary=msg,
                )
            ],
            privacy_notes=[msg],
        )

    if not config.enable_external_ti:
        msg = "External threat intelligence lookups disabled in settings."
        return ThreatCheckResult(
            overall_status=CheckStatus.SKIPPED,
            sources_checked=[
                ThreatIntelSourceResult(
                    source="Threat Intelligence",
                    status=CheckStatus.SKIPPED,
                    summary=msg,
                )
            ],
            privacy_notes=[msg],
        )

    outbound_url, had_sensitive = sanitize_url_for_external_api(
        parsed.normalized_url,
        redact_params=config.redact_sensitive_params,
    )
    if had_sensitive:
        privacy_notes.append(
            "Embedded credentials or sensitive query parameters were stripped/redacted before external TI queries."
        )

    source_results = list(
        await asyncio.gather(
            query_urlhaus(outbound_url, config, cache=cache),
            query_openphish(outbound_url, config),
            query_google_safebrowsing(outbound_url, config, cache=cache),
            query_virustotal(outbound_url, config, cache=cache),
        )
    )

    malicious_sources = [s.source for s in source_results if s.status == CheckStatus.MALICIOUS]
    suspicious_sources = [s.source for s in source_results if s.status == CheckStatus.SUSPICIOUS]
    clean_sources = [s.source for s in source_results if s.status == CheckStatus.CLEAN]
    unknown_sources = [s.source for s in source_results if s.status == CheckStatus.UNKNOWN]
    unavailable_sources = [
        s.source
        for s in source_results
        if s.status in (CheckStatus.UNAVAILABLE, CheckStatus.ERROR, CheckStatus.SKIPPED)
    ]

    if malicious_sources:
        overall = CheckStatus.MALICIOUS
    elif suspicious_sources:
        overall = CheckStatus.SUSPICIOUS
    elif clean_sources:
        overall = CheckStatus.CLEAN
    elif unknown_sources:
        overall = CheckStatus.UNKNOWN
    else:
        overall = CheckStatus.UNAVAILABLE

    return ThreatCheckResult(
        overall_status=overall,
        sources_checked=source_results,
        malicious_sources=malicious_sources,
        suspicious_sources=suspicious_sources,
        clean_sources=clean_sources,
        unknown_sources=unknown_sources,
        unavailable_sources=unavailable_sources,
        privacy_notes=privacy_notes,
    )
