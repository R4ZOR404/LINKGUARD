"""SSRF-protected HTTP and static HTML meta-refresh redirect analyzer for LINKGUARD."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from config import LinkGuardConfig
from core.dns_checker import resolve_host_ips_system
from core.models import CheckStatus, ParsedURL, RedirectAnalysisResult, RedirectHop
from core.url_parser import parse_url
from utils.helpers import SHORTENER_DOMAINS, SUSPICIOUS_TLDS
from utils.validator import (
    is_blocked_ip,
    normalize_ip,
    sanitize_for_display,
    validate_ssrf_target,
    validate_url,
)


class _MetaRefreshParser(HTMLParser):
    """Safe passive parser extracting static <meta http-equiv='refresh'> URLs."""

    def __init__(self) -> None:
        super().__init__()
        self.refresh_url: str = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.refresh_url or tag.lower() != "meta":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if attr_map.get("http-equiv", "").strip().lower() == "refresh":
            content = attr_map.get("content", "")
            match = re.search(r"url\s*=\s*['\"]?([^'\"\s;>]+)", content, re.IGNORECASE)
            if match:
                self.refresh_url = match.group(1).strip()


def extract_meta_refresh_url(html_text: str, base_url: str) -> str:
    """Extract and resolve static HTML meta refresh redirect target without JS."""
    parser = _MetaRefreshParser()
    try:
        parser.feed(html_text)
    except Exception:
        return ""
    if not parser.refresh_url:
        return ""
    return urljoin(base_url, parser.refresh_url)


def _format_ip_url(url_parts, pinned_ip: str, ascii_host: str) -> tuple[str, str, str]:
    """Build IP-pinned URL, Host header value, and SNI hostname."""
    ip_obj = normalize_ip(pinned_ip)
    host_for_url = f"[{ip_obj}]" if (ip_obj and ip_obj.version == 6) else str(ip_obj or pinned_ip)
    port = url_parts.port
    pinned_netloc = f"{host_for_url}:{port}" if port else host_for_url
    host_header = f"{ascii_host}:{port}" if port else ascii_host
    pinned_url = urlunsplit(
        (url_parts.scheme.lower(), pinned_netloc, url_parts.path or "/", url_parts.query, "")
    )
    return pinned_url, host_header, ascii_host


async def analyze_redirects(
    parsed: ParsedURL,
    config: LinkGuardConfig,
    active: bool | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> RedirectAnalysisResult:
    """Inspect redirect behavior passively or actively with SSRF & DNS rebinding guards.

    Never executes JavaScript or downloads binary files.
    """
    use_active = (config.scan_mode == "active") if active is None else active
    initial_url = parsed.normalized_url
    initial_domain = parsed.registered_domain or parsed.ascii_hostname

    if parsed.is_internal_target:
        return RedirectAnalysisResult(
            status=CheckStatus.BLOCKED,
            summary=f"SSRF protection blocked redirect check: {parsed.internal_reason}",
            initial_url=initial_url,
            final_url=initial_url,
            initial_domain=initial_domain,
            final_domain=initial_domain,
            shortener_detected=parsed.is_shortener,
            ssrf_blocked=True,
            suspicious_redirect=True,
            reasons=[parsed.internal_reason],
            hops=[
                RedirectHop(
                    hop=0,
                    url=initial_url,
                    domain=initial_domain,
                    redirect_type="BLOCKED",
                    note=parsed.internal_reason,
                )
            ],
        )

    if not use_active:
        reasons: list[str] = []
        if parsed.is_shortener:
            reasons.append(
                f"URL uses shortener service ({initial_domain}); destination hidden until expanded in Active mode."
            )
        return RedirectAnalysisResult(
            status=CheckStatus.SUSPICIOUS if parsed.is_shortener else CheckStatus.SKIPPED,
            summary=(
                "URL shortener detected (Passive Mode: no direct HTTP request sent)"
                if parsed.is_shortener
                else "Skipped in Passive Mode (enable Active Scan for live HTTP redirect trace)"
            ),
            initial_url=initial_url,
            final_url=initial_url,
            initial_domain=initial_domain,
            final_domain=initial_domain,
            shortener_detected=parsed.is_shortener,
            suspicious_redirect=parsed.is_shortener,
            reasons=reasons,
        )

    hops: list[RedirectHop] = []
    visited: set[str] = set()
    current_url = initial_url
    shortener_seen = parsed.is_shortener
    downgraded = False
    reasons: list[str] = []
    ssrf_blocked = False
    redirect_count = 0

    client_kwargs: dict = {
        "follow_redirects": False,
        "timeout": httpx.Timeout(config.request_timeout),
        "verify": True,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        for step in range(config.max_redirects + 1):
            if current_url in visited:
                reasons.append("Redirect loop detected and terminated.")
                break
            visited.add(current_url)

            ok_url, norm_url, err_url = validate_url(current_url)
            if not ok_url:
                reasons.append(f"Invalid redirect target URL: {err_url}")
                hops.append(
                    RedirectHop(
                        hop=step,
                        url=sanitize_for_display(current_url, 240),
                        domain="",
                        redirect_type="ERROR",
                        note=err_url,
                    )
                )
                break

            current_url = norm_url
            hop_parsed = parse_url(current_url)
            hop_domain = hop_parsed.registered_domain or hop_parsed.ascii_hostname
            if hop_parsed.is_shortener or hop_domain in SHORTENER_DOMAINS:
                shortener_seen = True

            # SSRF check on target URL before DNS/connect (skipped only when injected MockTransport is used AND host is public)
            ok_ssrf, ssrf_reason = validate_ssrf_target(current_url)
            if not ok_ssrf:
                ssrf_blocked = True
                reasons.append(f"SSRF blocked hop {step}: {ssrf_reason}")
                hops.append(
                    RedirectHop(
                        hop=step,
                        url=sanitize_for_display(current_url, 240),
                        domain=hop_domain,
                        redirect_type="BLOCKED",
                        note=ssrf_reason,
                    )
                )
                break

            pinned_ip = ""
            request_url = current_url
            headers = {"User-Agent": config.user_agent, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"}
            extensions: dict = {}

            if transport is None:
                try:
                    resolved_ips = await resolve_host_ips_system(
                        hop_parsed.ascii_hostname,
                        timeout=min(config.request_timeout, 5.0),
                    )
                except Exception as exc:
                    reasons.append(f"DNS lookup failed at hop {step} ({hop_domain}): {exc}")
                    hops.append(
                        RedirectHop(
                            hop=step,
                            url=sanitize_for_display(current_url, 240),
                            domain=hop_domain,
                            redirect_type="ERROR",
                            note=str(exc),
                        )
                    )
                    break

                if not resolved_ips:
                    reasons.append(f"No IP resolved for {hop_domain} at hop {step}")
                    break

                for ip_s in resolved_ips:
                    ip_obj = normalize_ip(ip_s)
                    if ip_obj is None:
                        ssrf_blocked = True
                        reasons.append(f"Invalid IP '{ip_s}' at hop {step}")
                        break
                    blocked, block_reason = is_blocked_ip(ip_obj)
                    if blocked:
                        ssrf_blocked = True
                        reasons.append(f"SSRF protection blocked resolved IP at hop {step}: {block_reason}")
                        break
                    if not pinned_ip:
                        pinned_ip = str(ip_obj)

                if ssrf_blocked:
                    hops.append(
                        RedirectHop(
                            hop=step,
                            url=sanitize_for_display(current_url, 240),
                            domain=hop_domain,
                            redirect_type="BLOCKED",
                            resolved_ip=pinned_ip,
                            note=reasons[-1],
                        )
                    )
                    break

                parts = urlsplit(current_url)
                request_url, host_header, sni_host = _format_ip_url(
                    parts, pinned_ip, hop_parsed.ascii_hostname
                )
                headers["Host"] = host_header
                if parts.scheme.lower() == "https" and not hop_parsed.is_ip_host:
                    extensions["sni_hostname"] = sni_host

            try:
                async with client.stream(
                    "GET",
                    request_url,
                    headers=headers,
                    extensions=extensions or None,
                ) as resp:
                    status_code = resp.status_code

                    # Check HTTP 3xx redirect
                    if 300 <= status_code < 400 and "location" in resp.headers:
                        raw_location = resp.headers["location"].strip()
                        next_url = urljoin(current_url, raw_location)
                        hops.append(
                            RedirectHop(
                                hop=step,
                                url=sanitize_for_display(current_url, 240),
                                domain=hop_domain,
                                status_code=status_code,
                                redirect_type="HTTP",
                                resolved_ip=pinned_ip,
                                note=f"Location -> {sanitize_for_display(next_url, 160)}",
                            )
                        )
                        if current_url.startswith("https://") and next_url.lower().startswith("http://"):
                            downgraded = True
                            reasons.append("Redirect downgrades HTTPS connection to unencrypted HTTP.")
                        if step >= config.max_redirects:
                            reasons.append(
                                f"Redirect limit ({config.max_redirects}) exceeded."
                            )
                            current_url = next_url
                            break
                        redirect_count += 1
                        current_url = next_url
                        continue

                    # Inspect static HTML meta-refresh ONLY if Content-Type is HTML (bounded read, no JS)
                    content_type = resp.headers.get("content-type", "").lower()
                    meta_next = ""
                    if 200 <= status_code < 300 and (
                        "text/html" in content_type or "application/xhtml" in content_type
                    ):
                        collected = bytearray()
                        async for chunk in resp.aiter_bytes():
                            collected.extend(chunk)
                            if len(collected) >= config.max_response_bytes:
                                break
                        html_text = bytes(collected[: config.max_response_bytes]).decode(
                            "utf-8", errors="replace"
                        )
                        meta_next = extract_meta_refresh_url(html_text, current_url)

                    if meta_next and meta_next != current_url:
                        hops.append(
                            RedirectHop(
                                hop=step,
                                url=sanitize_for_display(current_url, 240),
                                domain=hop_domain,
                                status_code=status_code,
                                redirect_type="META_REFRESH",
                                resolved_ip=pinned_ip,
                                note=f"Meta refresh -> {sanitize_for_display(meta_next, 160)}",
                            )
                        )
                        if current_url.startswith("https://") and meta_next.lower().startswith("http://"):
                            downgraded = True
                            reasons.append("Meta refresh downgrades HTTPS to unencrypted HTTP.")
                        if step >= config.max_redirects:
                            reasons.append(
                                f"Redirect limit ({config.max_redirects}) exceeded via meta refresh."
                            )
                            current_url = meta_next
                            break
                        redirect_count += 1
                        current_url = meta_next
                        continue

                    # Reached final target
                    hops.append(
                        RedirectHop(
                            hop=step,
                            url=sanitize_for_display(current_url, 240),
                            domain=hop_domain,
                            status_code=status_code,
                            redirect_type="TARGET",
                            resolved_ip=pinned_ip,
                            note="Final destination reached",
                        )
                    )
                    break

            except httpx.HTTPError as exc:
                reasons.append(f"HTTP error during redirect check at hop {step}: {exc}")
                hops.append(
                    RedirectHop(
                        hop=step,
                        url=sanitize_for_display(current_url, 240),
                        domain=hop_domain,
                        redirect_type="ERROR",
                        resolved_ip=pinned_ip,
                        note=str(exc),
                    )
                )
                break

    final_url = current_url
    final_domain = initial_domain
    final_tld = ""
    ok_final, norm_final, _ = validate_url(final_url)
    if ok_final:
        final_parsed = parse_url(norm_final)
        final_domain = final_parsed.registered_domain or final_parsed.ascii_hostname
        final_tld = final_parsed.tld

    domain_changed = bool(initial_domain and final_domain and final_domain != initial_domain)
    if domain_changed:
        reasons.append(f"Redirect changed destination domain: {initial_domain} -> {final_domain}")
    if final_tld in SUSPICIOUS_TLDS and domain_changed:
        reasons.append(f"Final redirect destination uses high-abuse TLD (.{final_tld})")

    suspicious = (
        ssrf_blocked
        or downgraded
        or (domain_changed and (shortener_seen or final_tld in SUSPICIOUS_TLDS or redirect_count >= 2))
        or redirect_count >= config.max_redirects
    )

    if ssrf_blocked:
        status = CheckStatus.BLOCKED
        summary = "SSRF PROTECTION TRIGGERED DURING REDIRECT"
    elif any(h.redirect_type == "ERROR" for h in hops) and redirect_count == 0 and len(hops) == 1:
        status = CheckStatus.ERROR
        summary = reasons[0] if reasons else "Target unreachable during redirect trace"
    elif suspicious:
        status = CheckStatus.SUSPICIOUS
        summary = f"SUSPICIOUS REDIRECT ({redirect_count} hops -> {final_domain})"
    elif redirect_count > 0:
        status = CheckStatus.CLEAN
        summary = f"NO SUSPICIOUS REDIRECT ({redirect_count} hops -> {final_domain})"
    else:
        status = CheckStatus.CLEAN
        summary = "NO SUSPICIOUS REDIRECT"

    return RedirectAnalysisResult(
        status=status,
        summary=summary,
        initial_url=initial_url,
        final_url=final_url,
        initial_domain=initial_domain,
        final_domain=final_domain,
        redirect_count=redirect_count,
        domain_changed=domain_changed,
        downgraded_to_http=downgraded,
        shortener_detected=shortener_seen,
        ssrf_blocked=ssrf_blocked,
        suspicious_redirect=suspicious,
        reasons=reasons,
        hops=hops,
    )
