"""SSL/TLS certificate checker with IP-pinned SSRF protection for LINKGUARD."""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.x509.oid import NameOID

try:
    import certifi
except ImportError:  # pragma: no cover
    certifi = None

from core.dns_checker import resolve_host_ips_system
from core.models import CheckStatus, ParsedURL, SSLResult
from utils.validator import is_blocked_ip, normalize_ip, validate_ssrf_target


def _parse_x509_der(der_bytes: bytes) -> dict[str, Any]:
    """Decode DER X.509 certificate metadata cleanly using cryptography."""
    cert = x509.load_der_x509_certificate(der_bytes)

    def _extract_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str:
        attrs = name.get_attributes_for_oid(oid)
        return str(attrs[0].value) if attrs else ""

    subject_cn = _extract_attr(cert.subject, NameOID.COMMON_NAME)
    issuer_org = _extract_attr(cert.issuer, NameOID.ORGANIZATION_NAME)
    issuer_cn = _extract_attr(cert.issuer, NameOID.COMMON_NAME)
    issuer = issuer_org or issuer_cn or cert.issuer.rfc4514_string()

    san_list: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_list = [str(name.value) for name in san_ext.value]
    except x509.ExtensionNotFound:
        san_list = []

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    now = datetime.now(timezone.utc)
    days_remaining = (not_after - now).days

    return {
        "subject_cn": subject_cn,
        "issuer": issuer,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_remaining,
        "is_expired": now > not_after,
        "is_self_signed": cert.issuer == cert.subject,
        "san_list": san_list[:20],
    }


def _sync_tls_handshake(
    target_ip: str,
    hostname: str,
    port: int,
    timeout: float,
    verify: bool,
) -> tuple[bytes | None, str, str]:
    """Perform TCP connect to pinned IP and wrap with TLS using SNI hostname."""
    family = socket.AF_INET6 if ":" in target_ip else socket.AF_INET
    if verify:
        cafile = certifi.where() if certifi is not None else None
        context = ssl.create_default_context(cafile=cafile)
    else:
        context = ssl._create_unverified_context()
    context.check_hostname = verify

    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target_ip, port))
        # Disable hostname check in wrap_socket if target is raw IP? No:
        # ssl.wrap_socket with server_hostname=hostname verifies against hostname
        # even when TCP socket connected to pinned target_ip!
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            der_bytes = ssock.getpeercert(binary_form=True)
            tls_ver = ssock.version() or ""
            cipher = ssock.cipher()
            cipher_name = cipher[0] if cipher else ""
            return der_bytes, tls_ver, cipher_name
    finally:
        try:
            sock.close()
        except OSError:
            pass


async def check_ssl_certificate(
    parsed: ParsedURL,
    timeout: float = 6.0,
    resolved_ips: list[str] | None = None,
    force_https_port: bool = False,
) -> SSLResult:
    """Inspect SSL/TLS availability, validity, expiration, and issuer securely."""
    if parsed.scheme != "https" and not force_https_port:
        return SSLResult(
            status=CheckStatus.SUSPICIOUS,
            https_available=False,
            is_valid=False,
            error="URL uses plain HTTP (unencrypted; no TLS certificate used).",
        )

    hostname = parsed.ascii_hostname
    port = 443 if (parsed.scheme == "http" and force_https_port) else parsed.effective_port

    # SSRF validation before resolving or connecting
    ok_ssrf, ssrf_reason = validate_ssrf_target(parsed.normalized_url, resolved_ips)
    if not ok_ssrf:
        return SSLResult(
            status=CheckStatus.BLOCKED,
            https_available=False,
            is_valid=False,
            error=f"SSRF protection blocked TLS check: {ssrf_reason}",
        )

    try:
        ips = resolved_ips or await resolve_host_ips_system(hostname, timeout=min(timeout, 4.0))
    except (OSError, asyncio.TimeoutError, socket.gaierror) as exc:
        return SSLResult(
            status=CheckStatus.ERROR,
            https_available=False,
            is_valid=False,
            error=f"Unable to resolve host for TLS check: {exc}",
        )

    if not ips:
        return SSLResult(
            status=CheckStatus.ERROR,
            https_available=False,
            is_valid=False,
            error="No IP addresses resolved for TLS handshake.",
        )

    # Validate EVERY resolved IP to prevent DNS rebinding
    pinned_ip = ""
    for ip_s in ips:
        ip_obj = normalize_ip(ip_s)
        if ip_obj is None:
            return SSLResult(
                status=CheckStatus.BLOCKED,
                error=f"Invalid resolved IP '{ip_s}'",
            )
        blocked, block_reason = is_blocked_ip(ip_obj)
        if blocked:
            return SSLResult(
                status=CheckStatus.BLOCKED,
                error=f"SSRF protection blocked resolved IP: {block_reason}",
            )
        if not pinned_ip:
            pinned_ip = str(ip_obj)

    loop = asyncio.get_running_loop()

    # 1. Strict verified handshake
    try:
        der_bytes, tls_ver, cipher_name = await asyncio.wait_for(
            loop.run_in_executor(
                None, _sync_tls_handshake, pinned_ip, hostname, port, timeout, True
            ),
            timeout=timeout + 1.0,
        )
        meta = _parse_x509_der(der_bytes) if der_bytes else {}
        return SSLResult(
            status=CheckStatus.CLEAN,
            https_available=True,
            is_valid=True,
            hostname_match=True,
            subject_cn=meta.get("subject_cn", ""),
            issuer=meta.get("issuer", ""),
            not_before=meta.get("not_before", ""),
            not_after=meta.get("not_after", ""),
            days_remaining=meta.get("days_remaining"),
            is_expired=bool(meta.get("is_expired", False)),
            is_self_signed=bool(meta.get("is_self_signed", False)),
            san_list=meta.get("san_list", []),
            tls_version=tls_ver,
            cipher_name=cipher_name,
        )
    except ssl.SSLCertVerificationError as verify_exc:
        verify_msg = str(verify_exc)
        # 2. Diagnostic-only read of untrusted peer cert metadata (never trusted)
        meta: dict[str, Any] = {}
        tls_ver = ""
        cipher_name = ""
        try:
            der_bytes, tls_ver, cipher_name = await asyncio.wait_for(
                loop.run_in_executor(
                    None, _sync_tls_handshake, pinned_ip, hostname, port, timeout, False
                ),
                timeout=timeout + 1.0,
            )
            if der_bytes:
                meta = _parse_x509_der(der_bytes)
        except Exception:
            pass

        lower_err = verify_msg.lower()
        hostname_match = "hostname mismatch" not in lower_err and "doesn't match" not in lower_err
        return SSLResult(
            status=CheckStatus.SUSPICIOUS,
            https_available=True,
            is_valid=False,
            hostname_match=hostname_match,
            subject_cn=meta.get("subject_cn", ""),
            issuer=meta.get("issuer", ""),
            not_before=meta.get("not_before", ""),
            not_after=meta.get("not_after", ""),
            days_remaining=meta.get("days_remaining"),
            is_expired=bool(meta.get("is_expired", "expired" in lower_err)),
            is_self_signed=bool(meta.get("is_self_signed", "self-signed" in lower_err)),
            san_list=meta.get("san_list", []),
            tls_version=tls_ver,
            cipher_name=cipher_name,
            error=f"TLS certificate validation failed: {verify_msg}",
        )
    except (ssl.SSLError, OSError, asyncio.TimeoutError) as exc:
        return SSLResult(
            status=CheckStatus.ERROR,
            https_available=False,
            is_valid=False,
            error=f"TLS connection error: {exc}",
        )
