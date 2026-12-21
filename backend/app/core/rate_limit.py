"""Sliding-window rate limiter used by the HTTP middleware.

Two stores are available, selected with ``RATE_LIMIT_STORE``:

- ``memory`` (default): process-local, fast, not shared between workers.
- ``database``: stores request timestamps in the ``rate_limit_hits`` table, so
  several instances that use the same database share one limit.

If the shared store is unavailable, the database limiter falls back to its
process-local window so requests are still limited. The interface stays the
same for both stores.
"""
from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_engine
from app.models import RateLimitHit

logger = logging.getLogger(__name__)


class SlidingWindowLimiter:
    """Process-local sliding-window limiter."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= now - window_seconds:
                bucket.popleft()
            if len(bucket) >= limit:
                retry = max(1, int(window_seconds - (now - bucket[0])) + 1)
                return False, retry
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class DatabaseSlidingWindowLimiter:
    """Sliding-window limiter backed by the application database.

    Multiple processes or instances using the same database see the same
    counters. Delete-count-insert is not a single atomic statement, so a small
    overshoot is possible when many requests arrive at the exact same moment;
    use an API gateway or a dedicated store when strict limits are required.
    """

    def __init__(self) -> None:
        self._fallback = SlidingWindowLimiter()

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = time.time()
        try:
            with Session(get_engine()) as session:
                session.execute(
                    delete(RateLimitHit).where(RateLimitHit.ts <= now - window_seconds)
                )
                bucket = list(
                    session.scalars(
                        select(RateLimitHit.ts)
                        .where(RateLimitHit.bucket_key == key)
                        .order_by(RateLimitHit.ts.asc())
                    ).all()
                )
                if len(bucket) >= limit:
                    retry = max(1, int(window_seconds - (now - bucket[0])) + 1)
                    session.commit()
                    return False, retry
                session.add(RateLimitHit(bucket_key=key, ts=now))
                session.commit()
                return True, 0
        except Exception:
            logger.warning(
                "Shared rate limit store is unavailable; using the in-memory window."
            )
            return self._fallback.allow(key, limit, window_seconds)

    def reset(self) -> None:
        self._fallback.reset()
        try:
            with Session(get_engine()) as session:
                session.execute(delete(RateLimitHit))
                session.commit()
        except Exception:
            # The table may not exist yet (before startup migration or in a fresh test DB).
            pass


class SwitchingLimiter:
    """Delegates to the configured store for each call."""

    def __init__(self) -> None:
        self._memory = SlidingWindowLimiter()
        self._database = DatabaseSlidingWindowLimiter()

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        if get_settings().rate_limit_store == "database":
            return self._database.allow(key, limit, window_seconds)
        return self._memory.allow(key, limit, window_seconds)

    def reset(self) -> None:
        self._memory.reset()
        self._database.reset()


limiter = SwitchingLimiter()
