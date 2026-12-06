"""OpenPhish public feed threat intelligence client for LINKGUARD."""

from __future__ import annotations

import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from config import CACHE_DIR, LinkGuardConfig, ensure_directories
from core.models import CheckStatus, ThreatIntelSourceResult
from utils.helpers import retry_async
from utils.logger import sanitize_log_text

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
OPENPHISH_CACHE_FILE = CACHE_DIR / "openphish_feed.txt"


def _is_cache_fresh(cache_file: Path, ttl_seconds: int) -> bool:
    if not cache_file.exists() or ttl_seconds <= 0:
        return False
    age = time.time() - cache_file.stat().st_mtime
    return age <= ttl_seconds


async def _load_openphish_feed(
    config: LinkGuardConfig,
    cache_file: Path = OPENPHISH_CACHE_FILE,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[set[str], str]:
    """Load OpenPhish feed from local cache or refresh safely over HTTPS.

    Matching is performed locally so private user URLs are never transmitted
    to OpenPhish.
    """
    ensure_directories()
    if transport is None and _is_cache_fresh(cache_file, config.cache_ttl_seconds):
        lines = cache_file.read_text(encoding="utf-8", errors="replace").splitlines()
        return {ln.strip().lower() for ln in lines if ln.strip()}, "local cache"

    async def _download() -> httpx.Response:
        client_kwargs: dict = {"timeout": config.request_timeout, "follow_redirects": True}
        if transport is not None:
            client_kwargs["transport"] = transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            return await client.get(
                OPENPHISH_FEED_URL,
                headers={"User-Agent": config.user_agent},
            )

    try:
        resp = await retry_async(_download, retries=config.retry_count)
        resp.raise_for_status()
        text = resp.text
        entries = {ln.strip().lower() for ln in text.splitlines() if ln.strip()}
        if transport is None and entries:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text("\n".join(sorted(entries)), encoding="utf-8")
        return entries, "live feed"
    except Exception as exc:
        if cache_file.exists():
            lines = cache_file.read_text(encoding="utf-8", errors="replace").splitlines()
            return {ln.strip().lower() for ln in lines if ln.strip()}, "stale local cache"
        raise RuntimeError(sanitize_log_text(str(exc))) from exc


async def query_openphish(
    url: str,
    config: LinkGuardConfig,
    cache_file: Path = OPENPHISH_CACHE_FILE,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ThreatIntelSourceResult:
    """Check a URL locally against OpenPhish community phishing feed."""
    try:
        feed, source_mode = await _load_openphish_feed(
            config, cache_file=cache_file, transport=transport
        )
    except RuntimeError as exc:
        return ThreatIntelSourceResult(
            source="OpenPhish",
            status=CheckStatus.UNAVAILABLE,
            summary=f"OpenPhish feed unavailable: {exc}",
        )

    target = url.strip().lower().rstrip("/")
    parsed_host = (urlsplit(target).hostname or "").lower()

    if target in feed or f"{target}/" in feed:
        return ThreatIntelSourceResult(
            source="OpenPhish",
            status=CheckStatus.MALICIOUS,
            summary=f"Exact URL match in OpenPhish feed ({source_mode}).",
            threat_type="phishing",
            tags=["phishing", "openphish"],
            reference=OPENPHISH_FEED_URL,
        )

    # Check whether exact host+path prefix or same phishing host exists in feed
    host_matches = [entry for entry in feed if (urlsplit(entry).hostname or "").lower() == parsed_host]
    if host_matches:
        return ThreatIntelSourceResult(
            source="OpenPhish",
            status=CheckStatus.SUSPICIOUS,
            summary=(
                f"Hostname '{parsed_host}' appears in {len(host_matches)} active OpenPhish feed entry(s) "
                f"({source_mode})."
            ),
            threat_type="phishing",
            tags=["phishing-host", "openphish"],
            reference=OPENPHISH_FEED_URL,
        )

    return ThreatIntelSourceResult(
        source="OpenPhish",
        status=CheckStatus.CLEAN,
        summary=f"Not found in OpenPhish feed ({len(feed)} entries checked via {source_mode}).",
    )
