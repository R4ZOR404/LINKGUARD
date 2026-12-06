"""Shared helper utilities: async retry, TTL cache, similarity, confusables."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, TypeVar

import httpx

T = TypeVar("T")

SHORTENER_DOMAINS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "s.id",
    "tiny.cc",
    "rebrand.ly",
    "lnkd.in",
    "bl.ink",
    "clck.ru",
    "v.gd",
    "qr.ae",
    "adf.ly",
    "bit.do",
    "short.io",
    "t.ly",
    "x.co",
}

SUSPICIOUS_TLDS: set[str] = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "click",
    "loan",
    "work",
    "icu",
    "buzz",
    "zip",
    "mov",
    "cfd",
    "sbs",
    "quest",
    "rest",
    "cam",
    "monster",
}

# Common Cyrillic / Greek / Leet homoglyph mappings to ASCII skeleton
CONFUSABLE_CHAR_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u0451": "e",  # ё
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    "\u0501": "d",  # ԁ
    "\u043a": "k",  # к
    "\u043c": "m",  # м
    "\u0442": "t",  # т
    "\u0432": "b",  # в
    # Cyrillic uppercase
    "\u0410": "a",
    "\u0412": "b",
    "\u0415": "e",
    "\u041a": "k",
    "\u041c": "m",
    "\u041d": "h",
    "\u041e": "o",
    "\u0420": "p",
    "\u0421": "c",
    "\u0422": "t",
    "\u0425": "x",
    "\u0406": "i",
    # Greek lowercase
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c2": "c",  # ς
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    # Latin lookalikes & diacritics
    "\u0131": "i",  # dotless i
    "\u00e0": "a",
    "\u00e1": "a",
    "\u00e2": "a",
    "\u00e4": "a",
    "\u00e8": "e",
    "\u00e9": "e",
    "\u00ea": "e",
    "\u00ed": "i",
    "\u00f3": "o",
    "\u00f4": "o",
    "\u00f6": "o",
    "\u00fa": "u",
    # Digits / leetspeak
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
}


def normalize_confusables(text: str) -> str:
    """Convert Unicode confusables and common digit substitutions to ASCII."""
    out: list[str] = []
    for ch in text.lower():
        out.append(CONFUSABLE_CHAR_MAP.get(ch, ch))
    normalized = "".join(out)
    normalized = normalized.replace("rn", "m").replace("vv", "w")
    return normalized


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (Damerau-Levenshtein) distance."""
    len_a, len_b = len(a), len(b)
    if len_a == 0:
        return len_b
    if len_b == 0:
        return len_a

    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[len_a][len_b]


def similarity_ratio(a: str, b: str) -> float:
    """Return similarity ratio in [0.0, 1.0] based on Damerau-Levenshtein."""
    if not a and not b:
        return 1.0
    max_len = max(len(a), len(b))
    if max_len == 0:
        return 1.0
    dist = damerau_levenshtein(a, b)
    return max(0.0, 1.0 - (dist / max_len))


@dataclass
class _CacheEntry:
    value: object
    expires_at: float


class TTLCache:
    """Simple async-friendly in-memory TTL cache."""

    def __init__(self, default_ttl: int = 3600) -> None:
        self.default_ttl = default_ttl
        self._store: dict[str, _CacheEntry] = {}

    def get(self, key: str) -> object | None:
        """Retrieve cached item if present and not expired."""
        if self.default_ttl <= 0:
            return None
        entry = self._store.get(key)
        if entry is None:
            return None
        if time.monotonic() >= entry.expires_at:
            self._store.pop(key, None)
            return None
        return entry.value

    def set(self, key: str, value: object, ttl: int | None = None) -> None:
        """Store value in cache with TTL in seconds."""
        effective_ttl = self.default_ttl if ttl is None else ttl
        if effective_ttl <= 0:
            return
        self._store[key] = _CacheEntry(
            value=value,
            expires_at=time.monotonic() + effective_ttl,
        )

    def clear(self) -> None:
        """Remove all cached entries."""
        self._store.clear()


async def retry_async(
    coro_factory: Callable[[], Awaitable[T]],
    retries: int = 2,
    base_delay: float = 0.6,
    retry_exceptions: tuple[type[BaseException], ...] = (
        httpx.TimeoutException,
        httpx.ConnectError,
        httpx.RemoteProtocolError,
        OSError,
        asyncio.TimeoutError,
    ),
) -> T:
    """Execute async operation with exponential backoff retries."""
    attempt = 0
    while True:
        try:
            return await coro_factory()
        except retry_exceptions:
            if attempt >= retries:
                raise
            delay = base_delay * (2**attempt)
            attempt += 1
            await asyncio.sleep(delay)
