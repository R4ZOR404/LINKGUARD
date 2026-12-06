"""Input validation, SSRF protection, and output sanitization for LINKGUARD."""

from __future__ import annotations

import ipaddress
import re
import socket
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}
DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file", "gopher", "ftp"}

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)

INTERNAL_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

INTERNAL_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".intranet",
    ".corp",
    ".home",
    ".lan",
    ".home.arpa",
)

SENSITIVE_PARAM_NAMES = {
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth",
    "auth_token",
    "apikey",
    "api_key",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "session",
    "sessionid",
    "sid",
    "jwt",
    "code",
    "state",
    "signature",
    "sig",
    "credential",
}

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
CLOUD_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}


def sanitize_for_display(text: str, max_len: int = 300) -> str:
    """Remove ANSI escape codes and control chars from untrusted text."""
    if not text:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _CTRL_CHARS_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def normalize_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard and obfuscated IP literals (IPv4, IPv6, int, hex, octal).

    Returns None if the host is not an IP literal.
    """
    if not host:
        return None
    stripped = host.strip().strip("[]").split("%")[0]
    if not stripped:
        return None

    # Direct standard IPv4 or IPv6
    try:
        ip_obj = ipaddress.ip_address(stripped)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        pass

    # Pure integer IPv4 (e.g. 2130706433) or hex (0x7f000001)
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)", stripped):
        try:
            val = int(stripped, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None

    # Dotted octal / hex IPv4 via socket.inet_aton (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    if re.fullmatch(r"[0-9a-fA-FxX.]+", stripped) and "." in stripped:
        try:
            packed = socket.inet_aton(stripped)
            return ipaddress.IPv4Address(packed)
        except OSError:
            return None

    return None


def is_blocked_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[bool, str]:
    """Check whether an IP address belongs to non-public / SSRF-restricted ranges."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj in CLOUD_METADATA_IPS:
        return True, f"Cloud metadata IP blocked ({ip_obj})"
    if ip_obj.is_loopback:
        return True, f"Loopback IP blocked ({ip_obj})"
    if ip_obj.is_private:
        return True, f"Private/RFC1918/ULA IP blocked ({ip_obj})"
    if ip_obj.is_link_local:
        return True, f"Link-local IP blocked ({ip_obj})"
    if ip_obj.is_multicast:
        return True, f"Multicast IP blocked ({ip_obj})"
    if ip_obj.is_unspecified:
        return True, f"Unspecified IP blocked ({ip_obj})"
    if ip_obj.is_reserved:
        return True, f"Reserved IP blocked ({ip_obj})"
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return True, f"Carrier-grade NAT IP blocked ({ip_obj})"
    if not ip_obj.is_global:
        return True, f"Non-global IP blocked ({ip_obj})"
    return False, ""


def is_internal_hostname(hostname: str) -> tuple[bool, str]:
    """Detect localhost, internal suffixes, and single-label hostnames."""
    if not hostname:
        return True, "Empty hostname"
    host = hostname.strip().rstrip(".").lower()

    ip_obj = normalize_ip(host)
    if ip_obj is not None:
        return is_blocked_ip(ip_obj)

    if host in INTERNAL_HOSTNAMES:
        return True, f"Internal hostname blocked ({host})"
    for suffix in INTERNAL_SUFFIXES:
        if host.endswith(suffix):
            return True, f"Internal domain suffix blocked ({suffix})"
    if "." not in host:
        return True, f"Single-label internal hostname blocked ({host})"
    return False, ""


def validate_url(raw_url: str) -> tuple[bool, str, str]:
    """Validate URL syntax, scheme, hostname, and port.

    Returns (is_valid, normalized_url, error_message).
    """
    if not isinstance(raw_url, str):
        return False, "", "URL must be a string."

    cleaned = raw_url.strip()
    if not cleaned:
        return False, "", "Empty URL input is not allowed."

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return False, "", "URL contains illegal control characters."

    if any(ch.isspace() for ch in cleaned):
        return False, "", "URL cannot contain whitespace characters."

    if "://" not in cleaned and ":" in cleaned.split("/", 1)[0]:
        maybe_scheme = cleaned.split(":", 1)[0].lower()
        if maybe_scheme in DANGEROUS_SCHEMES:
            return False, "", f"Unsupported or dangerous URI scheme: {maybe_scheme}"

    if "://" not in cleaned:
        return False, "", "URL must include http:// or https:// scheme."

    try:
        parts = urlsplit(cleaned)
    except ValueError as exc:
        return False, "", f"Malformed URL: {exc}"

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, "", f"Unsupported scheme '{scheme}'. Only http and https are allowed."

    if not parts.netloc:
        return False, "", "URL is missing a host."

    try:
        port = parts.port
    except ValueError:
        return False, "", "URL contains an invalid port number."

    if port is not None and not (1 <= port <= 65535):
        return False, "", f"Port out of range (1-65535): {port}"

    hostname = parts.hostname
    if not hostname:
        return False, "", "URL is missing a valid hostname."

    hostname_clean = hostname.rstrip(".")
    if not hostname_clean or len(hostname_clean) > 253:
        return False, "", "Hostname length is invalid."

    ip_obj = normalize_ip(hostname_clean)
    if ip_obj is None:
        # Validate domain labels (allow IDN/Unicode or ASCII LDH labels)
        try:
            ascii_host = hostname_clean.encode("idna").decode("ascii")
        except UnicodeError:
            return False, "", "Hostname contains invalid internationalized domain encoding."

        labels = ascii_host.split(".")
        if len(labels) == 1 and labels[0].lower() != "localhost":
            # Single-label hostnames (except localhost handled as internal target)
            # are invalid public URLs unless local host
            if not _HOSTNAME_LABEL_RE.match(labels[0]):
                return False, "", "Invalid hostname format."
        else:
            for label in labels:
                if not label or len(label) > 63 or not _HOSTNAME_LABEL_RE.match(label):
                    return False, "", f"Invalid DNS label in hostname: '{label}'"

    path = parts.path or "/"
    normalized = urlunsplit((scheme, parts.netloc, path, parts.query, parts.fragment))
    return True, normalized, ""


def validate_ssrf_target(
    url: str, resolved_ips: list[str] | None = None
) -> tuple[bool, str]:
    """Verify URL host and resolved IPs do not target internal/SSRF networks.

    Returns (is_safe_public, reason_if_blocked).
    """
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        return False, f"Invalid URL: {exc}"

    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        return False, f"Blocked non-HTTP(S) scheme: {parts.scheme}"

    host = (parts.hostname or "").strip()
    blocked, reason = is_internal_hostname(host)
    if blocked:
        return False, reason

    if resolved_ips:
        for ip_str in resolved_ips:
            ip_obj = normalize_ip(ip_str)
            if ip_obj is None:
                return False, f"Unrecognized resolved IP address: {ip_str}"
            ip_blocked, ip_reason = is_blocked_ip(ip_obj)
            if ip_blocked:
                return False, f"DNS resolved to restricted address: {ip_reason}"

    return True, ""


def sanitize_url_for_external_api(
    url: str, redact_params: bool = True
) -> tuple[str, bool]:
    """Strip credentials and optionally redact sensitive query parameter values.

    Returns (sanitized_url, had_sensitive_elements).
    """
    parts = urlsplit(url)
    had_sensitive = bool(parts.username or parts.password)

    # Rebuild netloc without userinfo
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port else host

    query = parts.query
    if redact_params and parts.query:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if k.lower() in SENSITIVE_PARAM_NAMES:
                had_sensitive = True
                redacted_pairs.append((k, "REDACTED"))
            else:
                redacted_pairs.append((k, v))
        query = urlencode(redacted_pairs)

    sanitized = urlunsplit((parts.scheme, netloc, parts.path or "/", query, ""))
    return sanitized, had_sensitive


def deduplicate_urls(urls: Iterable[str]) -> list[str]:
    """Deduplicate URLs while preserving original input order."""
    seen: set[str] = set()
    unique: list[str] = []
    for raw in urls:
        cleaned = raw.strip()
        if not cleaned:
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            unique.append(cleaned)
    return unique


def load_urls_from_txt(file_path: Path) -> tuple[list[str], list[tuple[int, str, str]]]:
    """Load, validate, and deduplicate URLs from a TXT file.

    Lines starting with '#' or blank lines are ignored.
    Returns (valid_unique_urls, invalid_entries[(line_no, raw_line, reason)]).
    """
    if not file_path.exists() or not file_path.is_file():
        raise FileNotFoundError(f"TXT file not found: {file_path}")

    raw_lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    valid_candidates: list[str] = []
    invalid_entries: list[tuple[int, str, str]] = []

    for idx, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ok, normalized, err = validate_url(stripped)
        if ok:
            valid_candidates.append(normalized)
        else:
            invalid_entries.append((idx, sanitize_for_display(stripped, 120), err))

    return deduplicate_urls(valid_candidates), invalid_entries
