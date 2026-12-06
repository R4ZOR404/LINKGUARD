"""Async DNS resolver module with SSRF IP inspection for LINKGUARD."""

from __future__ import annotations

import asyncio
import socket

import dns.asyncresolver
import dns.exception
import dns.resolver

from core.models import CheckStatus, DNSResult
from utils.helpers import TTLCache
from utils.validator import is_blocked_ip, normalize_ip


def _build_resolver(timeout: float) -> dns.asyncresolver.Resolver:
    """Create a cross-platform async DNS resolver (handles missing resolv.conf)."""
    try:
        resolver = dns.asyncresolver.Resolver(configure=True)
        if not resolver.nameservers:
            resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    except dns.resolver.NoResolverConfiguration:
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = ["1.1.1.1", "8.8.8.8"]

    resolver.timeout = min(timeout, 5.0)
    resolver.lifetime = min(timeout, 8.0)
    return resolver


async def resolve_host_ips_system(host: str, timeout: float = 5.0) -> list[str]:
    """Resolve A/AAAA IPs via OS getaddrinfo as fallback or pre-connect check."""
    ip_obj = normalize_ip(host)
    if ip_obj is not None:
        return [str(ip_obj)]

    loop = asyncio.get_running_loop()
    infos = await asyncio.wait_for(
        loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
        timeout=timeout,
    )
    seen: set[str] = set()
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if "%" in addr:
            addr = addr.split("%", 1)[0]
        if addr not in seen:
            seen.add(addr)
            ips.append(addr)
    return ips


async def check_dns(
    host: str,
    timeout: float = 6.0,
    cache: TTLCache | None = None,
) -> DNSResult:
    """Query A, AAAA, MX, and NS records and inspect resolved IPs for SSRF risks."""
    clean_host = host.strip().rstrip(".").lower()
    if not clean_host:
        return DNSResult(status=CheckStatus.ERROR, domain="", error="Empty hostname")

    ip_obj = normalize_ip(clean_host)
    if ip_obj is not None:
        blocked, reason = is_blocked_ip(ip_obj)
        ip_str = str(ip_obj)
        return DNSResult(
            status=CheckStatus.BLOCKED if blocked else CheckStatus.CLEAN,
            domain=ip_str,
            a_records=[ip_str] if ip_obj.version == 4 else [],
            aaaa_records=[ip_str] if ip_obj.version == 6 else [],
            all_ips=[ip_str],
            has_private_ip=blocked,
            private_ip_reason=reason,
        )

    cache_key = f"dns:{clean_host}"
    if cache is not None:
        cached = cache.get(cache_key)
        if isinstance(cached, DNSResult):
            return cached

    resolver = _build_resolver(timeout)

    async def _query_record(rtype: str) -> list[str]:
        try:
            answer = await resolver.resolve(clean_host, rtype)
            if rtype == "MX":
                records: list[str] = []
                for rdata in answer:
                    exch = str(rdata.exchange).rstrip(".") or "."
                    records.append(f"{rdata.preference} {exch}")
                return records
            if rtype == "NS":
                return [str(rdata.target).rstrip(".") for rdata in answer]
            return [rdata.to_text().strip() for rdata in answer]
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            OSError,
        ):
            return []

    a_records, aaaa_records, mx_records, ns_records = await asyncio.gather(
        _query_record("A"),
        _query_record("AAAA"),
        _query_record("MX"),
        _query_record("NS"),
    )

    error_msg = ""
    if not a_records and not aaaa_records:
        # Fallback to OS getaddrinfo (helpful for local /etc/hosts or restricted DNS environments)
        try:
            sys_ips = await resolve_host_ips_system(clean_host, timeout=min(timeout, 4.0))
            for ip_s in sys_ips:
                parsed_ip = normalize_ip(ip_s)
                if parsed_ip and parsed_ip.version == 4:
                    a_records.append(str(parsed_ip))
                elif parsed_ip and parsed_ip.version == 6:
                    aaaa_records.append(str(parsed_ip))
        except (OSError, asyncio.TimeoutError, socket.gaierror) as exc:
            error_msg = f"DNS resolution unavailable or failed: {exc}"

    all_ips = list(dict.fromkeys(a_records + aaaa_records))
    has_private_ip = False
    private_reason = ""
    for ip_str in all_ips:
        parsed_ip = normalize_ip(ip_str)
        if parsed_ip is not None:
            blocked, reason = is_blocked_ip(parsed_ip)
            if blocked:
                has_private_ip = True
                private_reason = reason
                break

    if has_private_ip:
        status = CheckStatus.BLOCKED
    elif all_ips:
        status = CheckStatus.CLEAN
    else:
        status = CheckStatus.ERROR if error_msg else CheckStatus.UNKNOWN
        if not error_msg:
            error_msg = "No A or AAAA DNS records found (NXDOMAIN or unresolved)."

    result = DNSResult(
        status=status,
        domain=clean_host,
        a_records=a_records,
        aaaa_records=aaaa_records,
        mx_records=mx_records,
        ns_records=ns_records,
        all_ips=all_ips,
        has_private_ip=has_private_ip,
        private_ip_reason=private_reason,
        error=error_msg,
    )
    if cache is not None and status in (CheckStatus.CLEAN, CheckStatus.BLOCKED):
        cache.set(cache_key, result)
    return result
