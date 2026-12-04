"""Throttling for failed login attempts."""

import math
import threading
import time
from collections import deque
from collections.abc import Callable


class LoginThrottle:
    """Sliding-window limits on failed logins, per account and per client address.

    The per-account limit stops guessing one user's password from many addresses;
    the per-client limit stops one address from spraying many accounts. State is
    kept in process memory, so a deployment with several workers or instances must
    move these counters to a shared store (for example Redis) to keep the limits.
    """

    def __init__(
        self,
        max_failures_per_account: int = 5,
        max_failures_per_client: int = 20,
        window_seconds: float = 15 * 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_per_account = max_failures_per_account
        self.max_per_client = max_failures_per_client
        self.window = window_seconds
        self.clock = clock
        self._failures: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def retry_after(self, client: str, username: str) -> int:
        """Return seconds until another attempt is allowed, or 0 if it is allowed now."""
        with self._lock:
            now = self.clock()
            waits = [
                failures[0] + self.window - now
                for key, limit in self._limits(client, username)
                if len(failures := self._recent(key, now)) >= limit
            ]
        return math.ceil(max(waits)) if waits else 0

    def record_failure(self, client: str, username: str) -> None:
        with self._lock:
            now = self.clock()
            for key, _ in self._limits(client, username):
                self._failures.setdefault(key, deque()).append(now)

    def reset_account(self, username: str) -> None:
        with self._lock:
            self._failures.pop(("account", username.lower()), None)

    def _limits(self, client: str, username: str) -> list[tuple[tuple[str, str], int]]:
        return [
            (("account", username.lower()), self.max_per_account),
            (("client", client), self.max_per_client),
        ]

    def _recent(self, key: tuple[str, str], now: float) -> deque[float]:
        failures = self._failures.get(key)
        if failures is None:
            return deque()
        while failures and failures[0] <= now - self.window:
            failures.popleft()
        if not failures:
            del self._failures[key]
        return failures
