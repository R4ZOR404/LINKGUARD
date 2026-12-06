"""Structured logging with sensitive data redaction for LINKGUARD."""

from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

from config import HISTORY_DIR, ensure_directories

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_USERINFO_RE = re.compile(r"(https?://)([^/\s:@]+):([^/\s@]+)@", re.IGNORECASE)
_SECRET_QUERY_RE = re.compile(
    r"([?&](?:key|apikey|api_key|token|access_token|auth|secret|password|passwd|session|sid|jwt|code)=)([^&\s#]+)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)


def sanitize_log_text(text: str) -> str:
    """Strip control characters, ANSI sequences, credentials, and tokens."""
    cleaned = _ANSI_RE.sub("", text)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ")
    cleaned = _USERINFO_RE.sub(r"\1***:***@", cleaned)
    cleaned = _SECRET_QUERY_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    return cleaned


class SensitiveDataFilter(logging.Filter):
    """Filter log records so secrets and credentials never reach disk."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = sanitize_log_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: sanitize_log_text(str(v)) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    sanitize_log_text(a) if isinstance(a, str) else a
                    for a in record.args
                )
        return True


def get_logger(name: str = "linkguard", log_dir: Path = HISTORY_DIR) -> logging.Logger:
    """Return configured rotating file logger for LINKGUARD."""
    ensure_directories()
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    logger.propagate = False

    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "linkguard.log"

    file_handler = RotatingFileHandler(
        filename=log_file,
        maxBytes=1_048_576,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.INFO)
    file_handler.addFilter(SensitiveDataFilter())
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    return logger
