"""URL structural and lexical anomaly analyzer for LINKGUARD."""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote

from core.models import ParsedURL, URLAnalysisResult

SUSPICIOUS_PARAM_KEYS: set[str] = {
    "redirect",
    "redirect_uri",
    "redirect_url",
    "url",
    "next",
    "return",
    "return_url",
    "returnto",
    "goto",
    "dest",
    "destination",
    "target",
    "continue",
    "callback",
    "forward",
    "cmd",
    "exec",
    "payload",
    "download",
}

SUSPICIOUS_EXTENSIONS: tuple[str, ...] = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".hta",
    ".msi",
    ".apk",
    ".dmg",
    ".iso",
    ".img",
    ".jar",
    ".dll",
    ".lnk",
    ".zip",
    ".rar",
    ".7z",
)

_PERCENT_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _detect_scripts(text: str) -> set[str]:
    """Identify Unicode script groups (LATIN, CYRILLIC, GREEK, etc.) in text."""
    scripts: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
        elif "LATIN" in name:
            scripts.add("LATIN")
        elif name:
            scripts.add(name.split()[0])
    return scripts


def analyze_url_structure(parsed: ParsedURL) -> URLAnalysisResult:
    """Analyze lexical, structural, encoding, Unicode, and port anomalies."""
    anomalies: list[str] = []
    suspicious_chars: list[str] = []
    suspicious_params: list[str] = []
    points = 0

    is_https = parsed.scheme == "https"
    if not is_https:
        anomalies.append("Unencrypted HTTP protocol used instead of HTTPS")
        points += 10

    url_len = len(parsed.normalized_url)
    if url_len > 150:
        anomalies.append(f"Unusually long URL ({url_len} characters)")
        points += 10
    elif url_len > 75:
        anomalies.append(f"Moderately long URL ({url_len} characters)")
        points += 4

    if parsed.has_credentials:
        anomalies.append("URL contains embedded username/password credentials (@ trick)")
        suspicious_chars.append("@ (userinfo)")
        points += 25

    if parsed.is_ip_host:
        anomalies.append(f"Direct IPv{parsed.ip_version} address used instead of domain name")
        points += 18

    if parsed.port is not None and parsed.port not in (80, 443):
        anomalies.append(f"Uncommon network port specified (:{parsed.port})")
        points += 10

    # Check suspicious characters in path/query/hostname
    path_and_query = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
    if "@" in path_and_query:
        suspicious_chars.append("@ in path/query")
        anomalies.append("Contains '@' character inside path or query")
        points += 8
    if "\\" in parsed.raw_url:
        suspicious_chars.append("\\")
        anomalies.append("Contains backslash character in URL")
        points += 8
    if "//" in parsed.path.lstrip("/"):
        suspicious_chars.append("// in path")
        anomalies.append("Contains extra '//' sequence inside URL path")
        points += 5
    if parsed.ascii_hostname.count("-") >= 3:
        suspicious_chars.append("excessive hyphens")
        anomalies.append("Hostname contains excessive hyphens (>= 3)")
        points += 8

    # Check subdomain depth
    sub_labels = [lbl for lbl in parsed.subdomain.split(".") if lbl]
    sub_depth = len(sub_labels)
    if sub_depth >= 3:
        anomalies.append(f"Deep subdomain nesting ({sub_depth} subdomain levels)")
        points += 10

    # Check URL encoding anomalies
    enc_matches = _PERCENT_ENC_RE.findall(parsed.raw_url)
    excessive_encoding = len(enc_matches) >= 6 or "%25" in parsed.raw_url.lower() or "%40" in parsed.raw_url.lower()
    if "%25" in parsed.raw_url.lower():
        anomalies.append("Double URL encoding (%25) detected")
        points += 10
    elif "%40" in parsed.raw_url.lower():
        anomalies.append("Encoded '@' (%40) detected in URL")
        points += 10
    elif len(enc_matches) >= 6:
        anomalies.append(f"Heavy URL percent-encoding ({len(enc_matches)} encoded sequences)")
        points += 6

    # Unicode / IDN homograph checks
    scripts = _detect_scripts(parsed.unicode_hostname)
    has_non_ascii_raw = any(ord(c) > 127 for c in parsed.raw_url)
    has_unicode_or_punycode = parsed.is_punycode or has_non_ascii_raw
    has_mixed_scripts = len(scripts) > 1 or ("CYRILLIC" in scripts) or ("GREEK" in scripts)

    if has_mixed_scripts:
        anomalies.append(
            f"Potential IDN homograph attack: suspicious scripts {', '.join(sorted(scripts))}"
        )
        points += 25
    elif parsed.is_punycode:
        anomalies.append(
            f"Internationalized domain uses Punycode ({parsed.ascii_hostname} -> {parsed.unicode_hostname})"
        )
        points += 10
    elif has_non_ascii_raw:
        anomalies.append("URL contains non-ASCII Unicode characters")
        points += 6

    # Suspicious query parameters (open redirect, nested URLs, command keys)
    for param_key, values in parsed.query_params.items():
        key_lower = param_key.lower()
        decoded_vals = [unquote(v) for v in values]
        has_nested_url = any(
            re.search(r"https?://", val, re.IGNORECASE) for val in decoded_vals
        )
        if key_lower in SUSPICIOUS_PARAM_KEYS or has_nested_url:
            suspicious_params.append(param_key)
    if suspicious_params:
        anomalies.append(
            f"Suspicious redirect/target query parameters: {', '.join(suspicious_params)}"
        )
        points += 10

    # Suspicious downloadable/executable file extension in path
    lower_path = parsed.path.lower()
    matched_ext = ""
    for ext in SUSPICIOUS_EXTENSIONS:
        if lower_path.endswith(ext):
            matched_ext = ext
            anomalies.append(f"URL path points directly to executable/archive file ({ext})")
            points += 16
            break

    status = "SUSPICIOUS" if points >= 20 else ("WARNING" if anomalies else "VALID")

    return URLAnalysisResult(
        status=status,
        is_https=is_https,
        url_length=url_len,
        subdomain_depth=sub_depth,
        uncommon_port=(parsed.port is not None and parsed.port not in (80, 443)),
        uses_ip_address=parsed.is_ip_host,
        has_credentials_in_url=parsed.has_credentials,
        has_unicode_or_punycode=has_unicode_or_punycode,
        has_mixed_scripts=has_mixed_scripts,
        excessive_encoding=excessive_encoding,
        suspicious_chars=suspicious_chars,
        suspicious_params=suspicious_params,
        suspicious_extension=matched_ext,
        anomalies=anomalies,
        severity_points=min(points, 45),
    )
