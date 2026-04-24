"""Corporate metrics contract and default thresholds.

This module defines:
- what metrics we calculate
- severity buckets we use
- default SLA thresholds (days)

Keep this as the single source of truth for report calculations/rendering.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List


SEVERITY_BUCKETS: List[str] = ["critical", "high", "medium", "low", "unassigned"]


@dataclass(frozen=True)
class SlaThresholds:
    """Default SLA thresholds in days by severity."""

    critical_days: int = 7
    high_days: int = 30
    medium_days: int = 90
    low_days: int = 180

    def as_dict(self) -> Dict[str, int]:
        return {
            "critical": self.critical_days,
            "high": self.high_days,
            "medium": self.medium_days,
            "low": self.low_days,
        }


DEFAULT_SLA = SlaThresholds()


def normalize_severity(value: str | None) -> str:
    if not value:
        return "unassigned"
    v = str(value).strip().lower()
    if v in ("critical", "high", "medium", "low"):
        return v
    return "unassigned"


def empty_severity_counter() -> Dict[str, int]:
    return {k: 0 for k in SEVERITY_BUCKETS}


def add_severities(counter: Dict[str, int], severities: Iterable[str]) -> Dict[str, int]:
    for s in severities:
        counter[normalize_severity(s)] += 1
    return counter

