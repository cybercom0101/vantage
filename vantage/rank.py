"""Deterministic ranking of findings into a single priority order.

priority = impact * effort_weight + breadth_bonus
  effort_weight rewards low-effort wins; breadth_bonus rewards findings that
  affect many objects (capped). Ties break by impact, then effort, then title,
  so the same input always yields the same order.
"""
from __future__ import annotations

from .findings import EFFORT_ORDER, Finding

_EFFORT_WEIGHT = {"trivial": 1.0, "low": 0.95, "moderate": 0.82, "high": 0.68}


def priority(f: Finding) -> float:
    breadth = min(len(f.affected), 10) * 0.8
    return round(f.impact * _EFFORT_WEIGHT.get(f.effort, 0.8) + breadth, 3)


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-priority(f), -f.impact,
                       EFFORT_ORDER.index(f.effort) if f.effort in EFFORT_ORDER else 9,
                       f.title),
    )


def is_quick_win(f: Finding) -> bool:
    """High impact that needs little effort - do these first."""
    return f.impact >= 75 and f.effort in ("trivial", "low")


def summarize(findings: list[Finding]) -> dict:
    bands = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        bands[f.band] += 1
    return {
        "total": len(findings),
        "bands": bands,
        "quick_wins": sum(1 for f in findings if is_quick_win(f)),
    }
