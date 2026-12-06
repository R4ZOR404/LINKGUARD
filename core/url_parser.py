"""URL parsing and structural normalization module for LINKGUARD."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import idna
import tldextract

from core.models import ParsedURL
from utils.helpers import SHORTENER_DOMAINS
from utils.validator import is_internal_hostname, normalize_ip, validate_url

# Strictly offline PSL extractor (never triggers unexpected network downloads)
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def parse_url(raw_url: str) -> ParsedURL:
    """Parse and normalize a validated HTTP/HTTPS URL into structured components.

    Raises ValueError if the URL fails validation.
    """
    ok, normalized, err = validate_url(raw_url)
    if not ok:
        raise ValueError(err)

    parts = urlsplit(normalized)
    scheme = parts.scheme.lower()
    raw_host = (parts.hostname or "").rstrip(".")
    username = parts.username or ""
    has_credentials = bool(parts.username or parts.password)

    port = parts.port
    effective_port = port if port is not None else (443 if scheme == "https" else 80)

    ip_obj = normalize_ip(raw_host)
    is_ip_host = ip_obj is not None
    ip_version = ip_obj.version if ip_obj is not None else None

    ascii_host = raw_host
    unicode_host = raw_host
    is_punycode = False

    if not is_ip_host and raw_host:
        try:
            ascii_host = idna.encode(raw_host, uts46=True).decode("ascii").lower()
        except idna.IDNAError:
            ascii_host = raw_host.lower()

        try:
            unicode_host = idna.decode(ascii_host).lower()
        except idna.IDNAError:
            unicode_host = raw_host.lower()

        is_punycode = "xn--" in ascii_host or ascii_host != unicode_host

    if is_ip_host:
        registered_domain = str(ip_obj)
        subdomain = ""
        tld = ""
    else:
        extracted = _EXTRACTOR(ascii_host)
        subdomain = extracted.subdomain.lower()
        tld = extracted.suffix.lower()
        if extracted.domain and extracted.suffix:
            registered_domain = f"{extracted.domain}.{extracted.suffix}".lower()
        elif extracted.domain:
            registered_domain = extracted.domain.lower()
        else:
            registered_domain = ascii_host.lower()

    query_params = parse_qs(parts.query, keep_blank_values=True)
    is_shortener = registered_domain in SHORTENER_DOMAINS or ascii_host in SHORTENER_DOMAINS
    is_internal, internal_reason = is_internal_hostname(raw_host)

    return ParsedURL(
        raw_url=raw_url,
        normalized_url=normalized,
        scheme=scheme,
        username=username,
        has_credentials=has_credentials,
        hostname=raw_host.lower(),
        ascii_hostname=ascii_host,
        unicode_hostname=unicode_host,
        port=port,
        effective_port=effective_port,
        registered_domain=registered_domain,
        subdomain=subdomain,
        tld=tld,
        path=parts.path or "/",
        query=parts.query,
        query_params=query_params,
        fragment=parts.fragment,
        is_ip_host=is_ip_host,
        ip_version=ip_version,
        is_punycode=is_punycode,
        is_shortener=is_shortener,
        is_internal_target=is_internal,
        internal_reason=internal_reason,
    )
