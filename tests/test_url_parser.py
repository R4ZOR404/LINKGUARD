"""Unit tests for core.url_parser."""

from __future__ import annotations

import pytest

from core.url_parser import parse_url


def test_parse_standard_https_url() -> None:
    parsed = parse_url("https://sub.example.com:8443/login?user=test#frag")
    assert parsed.scheme == "https"
    assert parsed.ascii_hostname == "sub.example.com"
    assert parsed.registered_domain == "example.com"
    assert parsed.subdomain == "sub"
    assert parsed.tld == "com"
    assert parsed.port == 8443
    assert parsed.effective_port == 8443
    assert parsed.path == "/login"
    assert parsed.query_params == {"user": ["test"]}
    assert parsed.is_ip_host is False
    assert parsed.is_internal_target is False


def test_parse_ip_address_url() -> None:
    parsed = parse_url("http://185.220.101.1/payload")
    assert parsed.is_ip_host is True
    assert parsed.ip_version == 4
    assert parsed.registered_domain == "185.220.101.1"
    assert parsed.is_internal_target is False


def test_parse_unicode_homograph_url() -> None:
    # Cyrillic 'а' (\u0430) + 'pple.com'
    parsed = parse_url("https://\u0430pple.com/verify")
    assert parsed.is_punycode is True
    assert parsed.ascii_hostname.startswith("xn--")
    assert "\u0430" in parsed.unicode_hostname


def test_parse_shortener_and_credentials() -> None:
    parsed = parse_url("https://paypal.com:pass@bit.ly/3xyz")
    assert parsed.has_credentials is True
    assert parsed.username == "paypal.com"
    assert parsed.is_shortener is True
    assert parsed.registered_domain == "bit.ly"


def test_parse_invalid_raises() -> None:
    with pytest.raises(ValueError):
        parse_url("not-a-valid-url")
