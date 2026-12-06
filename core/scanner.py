"""Async scan orchestrator connecting all LINKGUARD analysis layers."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from typing import Callable

from config import LinkGuardConfig
from core.domain_intel import gather_domain_intel
from core.models import (
    CheckStatus,
    RedirectAnalysisResult,
    ScanReport,
    SSLResult,
)
from core.official_checker import verify_official_website
from core.phishing_detector import detect_phishing
from core.redirect_analyzer import analyze_redirects
from core.risk_engine import calculate_risk_score
from core.ssl_checker import check_ssl_certificate
from core.threat_checker import check_threat_intelligence
from core.url_analyzer import analyze_url_structure
from core.url_parser import parse_url
from utils.helpers import TTLCache
from utils.logger import get_logger
from utils.validator import sanitize_for_display


class LinkGuardScanner:
    """High-level coordinator executing independent multi-layer URL scans."""

    def __init__(self, config: LinkGuardConfig | None = None) -> None:
        self.config = config or LinkGuardConfig.load()
        self.cache = TTLCache(default_ttl=self.config.cache_ttl_seconds)
        self.logger = get_logger()

    async def scan_url(
        self,
        raw_url: str,
        scan_mode: str | None = None,
        claimed_entity: str | None = None,
    ) -> ScanReport:
        """Scan a single URL across all enabled security layers independently."""
        mode = (scan_mode or self.config.scan_mode).lower()
        if mode not in ("passive", "active"):
            mode = "passive"

        parsed = parse_url(raw_url)
        scan_id = uuid.uuid4().hex[:12]
        timestamp = datetime.now(timezone.utc).isoformat()
        scan_errors: list[str] = []
        sources_checked: list[str] = [
            "URL Structure Analyzer",
            "Official Domain Registry",
            "Phishing Heuristic Engine",
        ]

        self.logger.info("Starting %s scan (%s) for %s", mode, scan_id, parsed.normalized_url)

        # Layer 1-3: Local structural, official verification, and phishing checks
        url_analysis = analyze_url_structure(parsed)
        official_check = verify_official_website(parsed, claimed_entity=claimed_entity)
        phishing_res = detect_phishing(parsed, url_analysis, official_check)

        # Layer 4 & 5: DNS + RDAP and Threat Intelligence (concurrent)
        domain_task = gather_domain_intel(parsed, self.config, cache=self.cache)
        ti_task = check_threat_intelligence(parsed, self.config, cache=self.cache)

        domain_res, ti_res = await asyncio.gather(
            domain_task, ti_task, return_exceptions=True
        )

        if isinstance(domain_res, Exception):
            scan_errors.append(f"Domain intelligence error: {domain_res}")
            from core.models import DNSResult, DomainIntelResult

            domain_intel = DomainIntelResult(
                status=CheckStatus.ERROR,
                domain=parsed.registered_domain or parsed.ascii_hostname,
                dns=DNSResult(status=CheckStatus.ERROR, domain=parsed.ascii_hostname),
                error=str(domain_res),
            )
        else:
            domain_intel = domain_res
            if self.config.enable_dns:
                sources_checked.append("DNS Resolver")
            if self.config.enable_rdap and not parsed.is_ip_host and not parsed.is_internal_target:
                sources_checked.append("RDAP Registry")
            if domain_intel.error:
                scan_errors.append(domain_intel.error)

        if isinstance(ti_res, Exception):
            scan_errors.append(f"Threat intelligence error: {ti_res}")
            from core.models import ThreatCheckResult

            threat_intel = ThreatCheckResult(overall_status=CheckStatus.ERROR)
        else:
            threat_intel = ti_res
            for src in threat_intel.sources_checked:
                sources_checked.append(f"{src.source} ({src.status.value})")
                if src.status == CheckStatus.ERROR:
                    scan_errors.append(f"{src.source}: {src.summary}")

        # Layer 6 & 7: SSL/TLS & Redirect analysis (Active mode vs Passive mode)
        if mode == "active":
            resolved_ips = domain_intel.dns.all_ips or None
            ssl_task = check_ssl_certificate(
                parsed,
                timeout=self.config.request_timeout,
                resolved_ips=resolved_ips,
            )
            redirect_task = analyze_redirects(parsed, self.config, active=True)
            ssl_res, redirect_res = await asyncio.gather(
                ssl_task, redirect_task, return_exceptions=True
            )

            if isinstance(ssl_res, Exception):
                scan_errors.append(f"SSL/TLS check error: {ssl_res}")
                ssl_check = SSLResult(status=CheckStatus.ERROR, error=str(ssl_res))
            else:
                ssl_check = ssl_res
                sources_checked.append("SSL/TLS Handshake")
                if ssl_check.error and ssl_check.status in (CheckStatus.ERROR, CheckStatus.BLOCKED):
                    scan_errors.append(ssl_check.error)

            if isinstance(redirect_res, Exception):
                scan_errors.append(f"Redirect analysis error: {redirect_res}")
                redirect_analysis = RedirectAnalysisResult(
                    status=CheckStatus.ERROR,
                    summary=f"Redirect check error: {redirect_res}",
                    initial_url=parsed.normalized_url,
                    final_url=parsed.normalized_url,
                )
            else:
                redirect_analysis = redirect_res
                sources_checked.append("HTTP Redirect Tracer (SSRF-Guarded)")
        else:
            ssl_check = SSLResult(
                status=CheckStatus.SKIPPED,
                https_available=(parsed.scheme == "https"),
                error=(
                    "Passive Mode: live TLS check skipped (enable Active Mode to verify certificate)."
                    if parsed.scheme == "https"
                    else "Plain HTTP URL (no TLS); Passive Mode skipped active probe."
                ),
            )
            redirect_analysis = await analyze_redirects(parsed, self.config, active=False)

        # Layer 8: Risk Scoring Engine
        risk = calculate_risk_score(
            parsed=parsed,
            url_analysis=url_analysis,
            phishing=phishing_res,
            threat_intel=threat_intel,
            redirect_analysis=redirect_analysis,
            domain_intel=domain_intel,
            ssl_check=ssl_check,
            official_check=official_check,
        )

        self.logger.info(
            "Completed scan %s: score=%d (%s)",
            scan_id,
            risk.score,
            risk.classification.value,
        )

        return ScanReport(
            scan_id=scan_id,
            url=sanitize_for_display(parsed.normalized_url, 500),
            scan_mode=mode,
            timestamp=timestamp,
            parsed=parsed,
            url_analysis=url_analysis,
            phishing=phishing_res,
            threat_intel=threat_intel,
            redirect_analysis=redirect_analysis,
            domain_intel=domain_intel,
            ssl_check=ssl_check,
            official_check=official_check,
            risk=risk,
            sources_checked=sources_checked,
            scan_errors=scan_errors,
        )

    async def scan_many(
        self,
        urls: list[str],
        scan_mode: str | None = None,
        on_item_complete: Callable[[str, ScanReport | None, str | None], None] | None = None,
    ) -> tuple[list[ScanReport], list[tuple[str, str]]]:
        """Scan multiple URLs concurrently with bounded semaphore and error isolation."""
        semaphore = asyncio.Semaphore(self.config.max_concurrency)
        reports: list[ScanReport] = []
        failures: list[tuple[str, str]] = []

        async def _worker(target_url: str) -> None:
            async with semaphore:
                try:
                    report = await self.scan_url(target_url, scan_mode=scan_mode)
                    reports.append(report)
                    if on_item_complete:
                        on_item_complete(target_url, report, None)
                except Exception as exc:
                    err_msg = sanitize_for_display(str(exc), 200)
                    self.logger.error("Scan failed for %s: %s", target_url, err_msg)
                    failures.append((target_url, err_msg))
                    if on_item_complete:
                        on_item_complete(target_url, None, err_msg)

        await asyncio.gather(*(_worker(u) for u in urls))
        return reports, failures
