"""Configuration management for LINKGUARD – Advanced URL Security Scanner.

Handles cross-platform paths via pathlib, environment variable loading for
optional API keys, and non-secret runtime settings persistence.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv

APP_NAME: str = "LINKGUARD"
APP_FULL_NAME: str = "LINKGUARD – Advanced URL Security Scanner"
AUTHOR: str = "R4Z0R404"
VERSION: str = "1.0.0"

BASE_DIR: Path = Path(__file__).resolve().parent
DATABASE_DIR: Path = BASE_DIR / "database"
OFFICIAL_DOMAINS_FILE: Path = DATABASE_DIR / "official_domains.json"

OUTPUT_DIR: Path = BASE_DIR / "output"
REPORTS_DIR: Path = OUTPUT_DIR / "reports"
JSON_DIR: Path = OUTPUT_DIR / "json"
CSV_DIR: Path = OUTPUT_DIR / "csv"
TXT_DIR: Path = OUTPUT_DIR / "txt"
HISTORY_DIR: Path = OUTPUT_DIR / "history"
CACHE_DIR: Path = OUTPUT_DIR / "cache"
USER_CONFIG_FILE: Path = OUTPUT_DIR / "config.json"

# Load .env if present without overriding explicitly exported env vars
load_dotenv(dotenv_path=BASE_DIR / ".env", override=False)


def ensure_directories() -> None:
    """Create all required output and cache directories safely."""
    for directory in (
        OUTPUT_DIR,
        REPORTS_DIR,
        JSON_DIR,
        CSV_DIR,
        TXT_DIR,
        HISTORY_DIR,
        CACHE_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _env_float(name: str, default: float, minimum: float, maximum: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


@dataclass
class LinkGuardConfig:
    """Runtime configuration for LINKGUARD scanner.

    API keys are intentionally excluded from JSON serialization so secrets
    are never written to config files or logs.
    """

    scan_mode: Literal["passive", "active"] = "passive"
    max_concurrency: int = 5
    request_timeout: float = 10.0
    max_redirects: int = 5
    retry_count: int = 2
    max_response_bytes: int = 524_288  # 512 KB cap for static HTML inspection
    user_agent: str = f"{APP_NAME}/{VERSION} (URL-Security-Scanner)"
    enable_dns: bool = True
    enable_rdap: bool = True
    enable_external_ti: bool = True
    redact_sensitive_params: bool = True
    cache_ttl_seconds: int = 3600

    # Session-only secrets (never saved to disk)
    _session_vt_api_key: str = field(default="", repr=False, compare=False)
    _session_gsb_api_key: str = field(default="", repr=False, compare=False)
    _session_urlhaus_auth_key: str = field(default="", repr=False, compare=False)

    @property
    def vt_api_key(self) -> str:
        """Return VirusTotal API key from session memory or environment."""
        return (self._session_vt_api_key or os.getenv("VT_API_KEY", "")).strip()

    @property
    def gsb_api_key(self) -> str:
        """Return Google Safe Browsing API key from session memory or environment."""
        return (self._session_gsb_api_key or os.getenv("GSB_API_KEY", "")).strip()

    @property
    def urlhaus_auth_key(self) -> str:
        """Return optional URLhaus Auth-Key from session memory or environment."""
        return (self._session_urlhaus_auth_key or os.getenv("URLHAUS_AUTH_KEY", "")).strip()

    def set_session_api_key(self, service: str, value: str) -> None:
        """Store an API key in session memory only (not written to disk)."""
        cleaned = value.strip()
        key = service.lower()
        if key == "virustotal":
            self._session_vt_api_key = cleaned
        elif key == "google_safebrowsing":
            self._session_gsb_api_key = cleaned
        elif key == "urlhaus":
            self._session_urlhaus_auth_key = cleaned
        else:
            raise ValueError(f"Unknown API key service: {service}")

    def validate(self) -> None:
        """Clamp and normalize configuration bounds."""
        if self.scan_mode not in ("passive", "active"):
            self.scan_mode = "passive"
        self.max_concurrency = max(1, min(25, int(self.max_concurrency)))
        self.request_timeout = max(2.0, min(60.0, float(self.request_timeout)))
        self.max_redirects = max(0, min(15, int(self.max_redirects)))
        self.retry_count = max(0, min(5, int(self.retry_count)))
        self.max_response_bytes = max(16_384, min(2_097_152, int(self.max_response_bytes)))
        self.cache_ttl_seconds = max(0, min(86_400, int(self.cache_ttl_seconds)))
        if not self.user_agent.strip():
            self.user_agent = f"{APP_NAME}/{VERSION} (URL-Security-Scanner)"

    def to_public_dict(self) -> dict[str, object]:
        """Serialize non-secret configuration fields."""
        data = asdict(self)
        for secret_key in (
            "_session_vt_api_key",
            "_session_gsb_api_key",
            "_session_urlhaus_auth_key",
        ):
            data.pop(secret_key, None)
        return data

    def save(self, path: Path = USER_CONFIG_FILE) -> None:
        """Persist non-secret configuration to JSON."""
        ensure_directories()
        self.validate()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.to_public_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: Path = USER_CONFIG_FILE) -> LinkGuardConfig:
        """Load configuration from environment defaults and local JSON file."""
        ensure_directories()
        raw_mode = os.getenv("LINKGUARD_SCAN_MODE", "passive").strip().lower()
        scan_mode: Literal["passive", "active"] = (
            "active" if raw_mode == "active" else "passive"
        )
        cfg = cls(
            scan_mode=scan_mode,
            max_concurrency=_env_int("LINKGUARD_MAX_CONCURRENCY", 5, 1, 25),
            request_timeout=_env_float("LINKGUARD_REQUEST_TIMEOUT", 10.0, 2.0, 60.0),
            max_redirects=_env_int("LINKGUARD_MAX_REDIRECTS", 5, 0, 15),
            retry_count=_env_int("LINKGUARD_RETRY_COUNT", 2, 0, 5),
            user_agent=os.getenv(
                "LINKGUARD_USER_AGENT", f"{APP_NAME}/{VERSION} (URL-Security-Scanner)"
            ),
            enable_external_ti=_env_bool("LINKGUARD_ENABLE_EXTERNAL_TI", True),
            redact_sensitive_params=_env_bool("LINKGUARD_REDACT_SENSITIVE_PARAMS", True),
        )
        if path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    allowed_keys = set(cls.__dataclass_fields__.keys()) - {
                        "_session_vt_api_key",
                        "_session_gsb_api_key",
                        "_session_urlhaus_auth_key",
                    }
                    for key, val in loaded.items():
                        if key in allowed_keys:
                            setattr(cfg, key, val)
            except (OSError, json.JSONDecodeError, TypeError):
                pass
        cfg.validate()
        return cfg
