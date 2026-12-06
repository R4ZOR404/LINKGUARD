"""Comprehensive integration and mock security suite covering all 15 scenarios."""

from __future__ import annotations

import json
import ssl
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from config import LinkGuardConfig
from core.models import CheckStatus, DNSResult, DomainIntelResult, RiskLevel, SSLResult
from core.redirect_analyzer import analyze_redirects, extract_meta_refresh_url
from core.scanner import LinkGuardScanner
from core.ssl_checker import check_ssl_certificate
from core.threat_checker import check_threat_intelligence
from core.url_parser import parse_url
from services.google_safebrowsing import query_google_safebrowsing
from services.openphish import query_openphish
from services.urlhaus import query_urlhaus
from services.virustotal import query_virustotal
from utils.storage import append_history, export_csv, export_html, export_json, export_txt, load_history


@pytest.mark.asyncio
async def test_redirect_chain_http_and_meta_refresh_with_mock_transport() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://bit.ly/demo":
            return httpx.Response(301, headers={"Location": "https://mid.example/step2"})
        if url == "https://mid.example/step2":
            html = '<html><head><meta http-equiv="refresh" content="0;url=http://final-drop.xyz/login"></head></html>'
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text=html)
        if url == "http://final-drop.xyz/login":
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html>ok</html>")
        return httpx.Response(404)

    transport = httpx.MockTransport(_handler)
    cfg = LinkGuardConfig(scan_mode="active", max_redirects=5)
    parsed = parse_url("https://bit.ly/demo")
    res = await analyze_redirects(parsed, cfg, active=True, transport=transport)

    assert res.redirect_count == 2
    assert res.final_url == "http://final-drop.xyz/login"
    assert res.domain_changed is True
    assert res.downgraded_to_http is True
    assert res.shortener_detected is True
    assert res.suspicious_redirect is True
    assert res.status == CheckStatus.SUSPICIOUS


@pytest.mark.asyncio
async def test_redirect_blocks_ssrf_hop_to_localhost() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://public.example/go":
            return httpx.Response(302, headers={"Location": "http://127.0.0.1:8080/internal-admin"})
        return httpx.Response(200, text="should never be reached")

    transport = httpx.MockTransport(_handler)
    cfg = LinkGuardConfig(scan_mode="active")
    parsed = parse_url("https://public.example/go")
    res = await analyze_redirects(parsed, cfg, active=True, transport=transport)

    assert res.ssrf_blocked is True
    assert res.status == CheckStatus.BLOCKED
    assert any(h.redirect_type == "BLOCKED" for h in res.hops)


def test_extract_meta_refresh_url_handles_relative_and_quoted() -> None:
    html = '<meta http-equiv="REFRESH" content="3; URL=\'/next/page\'">'
    assert extract_meta_refresh_url(html, "https://example.com/start") == "https://example.com/next/page"


@pytest.mark.asyncio
async def test_threat_intel_services_mocked(tmp_path: Path) -> None:
    cfg = LinkGuardConfig()
    cfg.set_session_api_key("virustotal", "dummy-vt-key")
    cfg.set_session_api_key("google_safebrowsing", "dummy-gsb-key")

    uh_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={
                "query_status": "ok",
                "threat": "malware_download",
                "url_status": "online",
                "tags": ["exe", "trojan"],
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
            },
        )
    )
    uh_res = await query_urlhaus("https://evil.example/a.exe", cfg, transport=uh_transport)
    assert uh_res.status == CheckStatus.MALICIOUS

    op_transport = httpx.MockTransport(
        lambda req: httpx.Response(200, text="https://evil.example/a.exe\nhttps://phish.example/login\n")
    )
    op_res = await query_openphish(
        "https://evil.example/a.exe",
        cfg,
        cache_file=tmp_path / "openphish.txt",
        transport=op_transport,
    )
    assert op_res.status == CheckStatus.MALICIOUS

    gsb_transport = httpx.MockTransport(lambda req: httpx.Response(200, json={}))
    gsb_res = await query_google_safebrowsing("https://example.com/", cfg, transport=gsb_transport)
    assert gsb_res.status == CheckStatus.CLEAN

    vt_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 3,
                            "suspicious": 1,
                            "harmless": 60,
                            "undetected": 10,
                        }
                    }
                }
            },
        )
    )
    vt_res = await query_virustotal("https://evil.example/a.exe", cfg, transport=vt_transport)
    assert vt_res.status == CheckStatus.MALICIOUS


@pytest.mark.asyncio
async def test_threat_checker_privacy_blocks_internal_url() -> None:
    cfg = LinkGuardConfig(enable_external_ti=True)
    parsed = parse_url("http://192.168.1.50/secret?token=12345")
    res = await check_threat_intelligence(parsed, cfg)
    assert res.overall_status == CheckStatus.SKIPPED
    assert len(res.privacy_notes) == 1


@pytest.mark.asyncio
async def test_ssl_checker_handles_verification_error_and_ssrf_block() -> None:
    # SSRF block test
    internal_parsed = parse_url("https://localhost:8443/")
    blocked = await check_ssl_certificate(internal_parsed)
    assert blocked.status == CheckStatus.BLOCKED

    # Mocked TLS verification failure
    public_parsed = parse_url("https://expired.example/")
    with (
        patch("core.ssl_checker.resolve_host_ips_system", AsyncMock(return_value=["93.184.216.34"])),
        patch(
            "core.ssl_checker._sync_tls_handshake",
            side_effect=[ssl.SSLCertVerificationError("certificate has expired"), OSError("diag skip")],
        ),
    ):
        ssl_res = await check_ssl_certificate(public_parsed, timeout=2.0)
    assert ssl_res.status == CheckStatus.SUSPICIOUS
    assert ssl_res.is_valid is False
    assert ssl_res.is_expired is True


@pytest.mark.asyncio
async def test_batch_scan_isolation_and_all_exports(tmp_path: Path) -> None:
    cfg = LinkGuardConfig(scan_mode="passive", enable_external_ti=False, enable_rdap=False)
    scanner = LinkGuardScanner(cfg)

    async def _mock_intel(parsed, *_args, **_kwargs):
        if "broken-dns" in parsed.ascii_hostname:
            return DomainIntelResult(
                status=CheckStatus.ERROR,
                domain=parsed.ascii_hostname,
                dns=DNSResult(status=CheckStatus.ERROR, domain=parsed.ascii_hostname, error="NXDOMAIN"),
                error="NXDOMAIN",
            )
        if "crash-test" in parsed.ascii_hostname:
            raise RuntimeError("Simulated isolated module error")
        return DomainIntelResult(
            status=CheckStatus.CLEAN,
            domain=parsed.registered_domain or parsed.ascii_hostname,
            dns=DNSResult(status=CheckStatus.CLEAN, domain=parsed.ascii_hostname, all_ips=["93.184.216.34"]),
        )

    urls = [
        "https://example.com/",
        "http://example.org/login",
        "https://paypa1.com/verify",
        "https://broken-dns.invalid/",
        "http://127.0.0.1/admin",
        "https://аpple.com/secure",
        "https://bit.ly/test123",
    ]

    with patch("core.scanner.gather_domain_intel", side_effect=_mock_intel):
        reports, failures = await scanner.scan_many(urls, scan_mode="passive")

    assert len(reports) == len(urls)
    assert failures == []

    # Export all 4 report formats + history into tmp_path
    hist_file = tmp_path / "history.json"
    append_history(reports, history_file=hist_file)
    history = load_history(limit=10, history_file=hist_file)
    assert len(history) == len(urls)

    json_path = export_json(reports, output_dir=tmp_path)
    csv_path = export_csv(reports, output_dir=tmp_path)
    txt_path = export_txt(reports, output_dir=tmp_path)
    html_path = export_html(reports, output_dir=tmp_path)

    for p in (json_path, csv_path, txt_path, html_path):
        assert p.exists()
        assert p.stat().st_size > 0

    parsed_json = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed_json["total_urls"] == len(urls)
    assert "<script>" not in html_path.read_text(encoding="utf-8")
