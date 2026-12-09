"""In-memory privacy-safe repository for redacted scan history and stats."""

import re
from collections import deque
from datetime import datetime, timezone
from threading import Lock

from app.models.schemas import AnalyzeResponse, HistoryEntry, HistorySummary

# Replace digits with asterisks before storing a short preview snippet
DIGIT_MASK_RE = re.compile(r"\d")


def redact_preview(text: str, max_len: int = 72) -> str:
    """Create a short, digit-masked preview for privacy-safe history display."""
    # Collapse extra whitespace before masking numeric digits
    collapsed = " ".join(text.split())
    masked = DIGIT_MASK_RE.sub("*", collapsed)
    if len(masked) <= max_len:
        return masked
    # Truncate long previews with an ellipsis
    return f"{masked[: max_len - 3]}..."


class InMemoryHistoryStore:
    """Thread-safe in-memory store for recent redacted checks and totals."""

    def __init__(self, max_entries: int = 25) -> None:
        """Initialize bounded deque and aggregate verdict counters."""
        # Use a mutex and bounded deque to keep memory usage constant
        self._lock = Lock()
        self._entries: deque[HistoryEntry] = deque(maxlen=max_entries)
        self._total_checked = 0
        self._high_risk_count = 0
        self._caution_count = 0
        self._safe_count = 0

    def record_check(
        self,
        response: AnalyzeResponse,
        raw_message: str,
    ) -> HistoryEntry:
        """Store a redacted summary entry and update aggregate counters."""
        # Build a redacted record with UTC timestamp before acquiring lock
        entry = HistoryEntry(
            fingerprint=response.fingerprint,
            channel=response.channel,
            risk_score=response.risk_score,
            verdict=response.verdict,
            preview=redact_preview(raw_message),
            recorded_at=datetime.now(timezone.utc).isoformat(),
        )
        # Prepend newest entry and increment matching verdict counter
        with self._lock:
            self._entries.appendleft(entry)
            self._total_checked += 1
            if response.verdict == "High Risk":
                self._high_risk_count += 1
            elif response.verdict == "Caution":
                self._caution_count += 1
            else:
                self._safe_count += 1
        return entry

    def get_summary(self) -> HistorySummary:
        """Return aggregate verdict counts and recent redacted entries."""
        # Copy deque into a plain list while holding the lock
        with self._lock:
            return HistorySummary(
                total_checked=self._total_checked,
                high_risk_count=self._high_risk_count,
                caution_count=self._caution_count,
                safe_count=self._safe_count,
                recent_entries=list(self._entries),
            )

    def clear(self) -> None:
        """Reset all in-memory counters and entries."""
        # Clear stored entries and zero out all verdict counters
        with self._lock:
            self._entries.clear()
            self._total_checked = 0
            self._high_risk_count = 0
            self._caution_count = 0
            self._safe_count = 0


# Shared singleton instance used by API routes
history_store = InMemoryHistoryStore()
