"""Unit tests for URL validation, SSRF protection, and input/output sanitization."""

from __future__ import annotations

from pathlib import Path

import pytest

from utils.validator import (
    deduplicate_urls,
    load_urls_from_txt,
    normalize_ip,
    sanitize_for_display,
    sanitize_url_for_external_api,
    validate_ssrf_target,
    validate_url,
)


def test_validate_url_valid_cases() -> None:
    ok, norm, err = validate_url("https://example.com/path?a=1")
    assert ok is True
    assert norm == "https://example.com/path?a=1"
    assert err == ""

    ok_http, norm_http, _ = validate_url("http://example.com")
    assert ok_http is True
    assert norm_http == "http://example.com/"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "not a valid url",
        "example.com",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "http://",
        "https://example.com:99999/test",
        "https://bad host.com/test",
    ],
)
def test_validate_url_invalid_cases(bad_url: str) -> None:
    ok, _, err = validate_url(bad_url)
    assert ok is False
    assert err != ""


@pytest.mark.parametrize(
    "internal_url",
    [
        "http://127.0.0.1/admin",
        "http://localhost:8080/login",
        "http://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/secret",
        "http://172.16.0.10/",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://internal.corp.local/api",
        "http://2130706433/",       # integer 127.0.0.1
        "http://0x7f000001/",       # hex 127.0.0.1
        "http://0177.0.0.1/",       # octal 127.0.0.1
    ],
)
def test_ssrf_blocks_internal_and_obfuscated_targets(internal_url: str) -> None:
    is_safe, reason = validate_ssrf_target(internal_url)
    assert is_safe is False
    assert reason != ""


def test_ssrf_blocks_dns_rebinding_to_private_ip() -> None:
    is_safe, reason = validate_ssrf_target(
        "https://public-looking-domain.example/",
        resolved_ips=["192.168.10.25"],
    )
    assert is_safe is False
    assert "restricted" in reason.lower()


def test_ssrf_allows_public_ip_and_domain() -> None:
    is_safe, reason = validate_ssrf_target(
        "https://example.com/",
        resolved_ips=["93.184.216.34"],
    )
    assert is_safe is True
    assert reason == ""


def test_normalize_ip_handles_ipv4_mapped_ipv6() -> None:
    ip_obj = normalize_ip("::ffff:127.0.0.1")
    assert ip_obj is not None
    assert str(ip_obj) == "127.0.0.1"


def test_sanitize_url_for_external_api_redacts_secrets() -> None:
    raw = "https://alice:SuperSecret@example.com/auth?token=abc123&page=1"
    cleaned, had_sensitive = sanitize_url_for_external_api(raw, redact_params=True)
    assert had_sensitive is True
    assert "alice" not in cleaned
    assert "SuperSecret" not in cleaned
    assert "abc123" not in cleaned
    assert "token=REDACTED" in cleaned
    assert "page=1" in cleaned


def test_sanitize_for_display_strips_ansi_sequences() -> None:
    dirty = "\x1b[31mFAKE_ALERT\x1b[0m\nNextLine"
    cleaned = sanitize_for_display(dirty)
    assert "\x1b" not in cleaned
    assert "\n" not in cleaned
    assert "FAKE_ALERT" in cleaned


def test_deduplicate_and_load_txt(tmp_path: Path) -> None:
    txt_file = tmp_path / "urls.txt"
    txt_file.write_text(
        "\n# Comment line\n"
        "https://example.com\n"
        "https://example.com\n"
        "invalid_line\n"
        "http://example.org/test\n",
        encoding="utf-8",
    )
    valid, invalid = load_urls_from_txt(txt_file)
    assert valid == ["https://example.com/", "http://example.org/test"]
    assert len(invalid) == 1
    assert deduplicate_urls(["https://a.com", "https://a.com", "https://b.com"]) == [
        "https://a.com",
        "https://b.com",
    ]
