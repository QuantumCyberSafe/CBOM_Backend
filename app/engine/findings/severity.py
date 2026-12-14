"""Context-aware severity calculation (CONFIDENTIAL — server-side only; documented in docs/SEVERITY_RULES.md).

Order of application (each step is recorded in the rationale):

1. Status gate — ``unknown`` and ``not_assessed`` findings always get severity ``unknown``;
   ``informational`` findings always get ``informational``. Missing evidence never becomes a vulnerability.
2. Base severity of the rule (or the per-hit base chosen by the rule from actual parameters).
3. Exposure (only for exposure-sensitive rules):
     internet-exposed  -> +1 level (to at most ``high``; ``critical`` only if the rule allows it)
     internal-only     -> -1 level (not below ``low``)
     network_reachable / unknown -> unchanged
4. Evidence confidence: ``low`` -> -1 level (not below ``low``).
5. Usage context: non-production path (tests/examples/docs) -> -1; disabled / not-in-use key or
   certificate -> -1 (not below ``low``).
6. Potential (not confirmed) findings are capped at ``high``.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.schemas.enums import SEVERITY_ORDER, SEVERITY_RANK, Confidence, Exposure, FindingStatus, Severity

_GRADED = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


@dataclass
class SeverityContext:
    exposure: Exposure = Exposure.UNKNOWN
    confidence: Confidence = Confidence.UNKNOWN
    non_production: bool = False
    inactive: bool = False


def _shift(sev: Severity, delta: int, ceiling: Severity = Severity.HIGH, floor: Severity = Severity.LOW) -> Severity:
    if sev not in _GRADED:
        return sev
    i = _GRADED.index(sev) + delta
    i = max(_GRADED.index(floor), min(_GRADED.index(ceiling), i))
    return _GRADED[i]


def compute_severity(base: Severity, status: FindingStatus, ctx: SeverityContext, *, exposure_sensitive: bool,
                     allow_critical: bool = False) -> tuple[Severity, list[str]]:
    why: list[str] = []
    if status in (FindingStatus.UNKNOWN, FindingStatus.NOT_ASSESSED):
        return Severity.UNKNOWN, [f"status={status.value}: severity cannot be determined from available evidence"]
    if status == FindingStatus.INFORMATIONAL:
        return Severity.INFORMATIONAL, ["informational observation"]
    sev = base
    why.append(f"base={base.value}")
    if sev in (Severity.INFORMATIONAL, Severity.UNKNOWN):
        return sev, why
    ceiling = Severity.CRITICAL if allow_critical else max(base, Severity.HIGH, key=lambda s: SEVERITY_RANK[s])
    if exposure_sensitive:
        if ctx.exposure == Exposure.INTERNET:
            new = _shift(sev, +1, ceiling=ceiling)
            if new != sev:
                why.append(f"internet-exposed: {sev.value}->{new.value}")
            sev = new
        elif ctx.exposure == Exposure.INTERNAL:
            new = _shift(sev, -1)
            if new != sev:
                why.append(f"internal-only exposure: {sev.value}->{new.value}")
            sev = new
    if ctx.confidence == Confidence.LOW:
        new = _shift(sev, -1, ceiling=Severity.CRITICAL)
        if new != sev:
            why.append(f"low evidence confidence: {sev.value}->{new.value}")
        sev = new
    if ctx.non_production:
        new = _shift(sev, -1, ceiling=Severity.CRITICAL)
        if new != sev:
            why.append(f"non-production path: {sev.value}->{new.value}")
        sev = new
    if ctx.inactive:
        new = _shift(sev, -1, ceiling=Severity.CRITICAL)
        if new != sev:
            why.append(f"disabled / not in use: {sev.value}->{new.value}")
        sev = new
    if status == FindingStatus.POTENTIAL_RISK and SEVERITY_RANK[sev] > SEVERITY_RANK[Severity.HIGH]:
        why.append("potential (unconfirmed) finding capped at high")
        sev = Severity.HIGH
    return sev, why


def max_severity(items: list[Severity]) -> Severity | None:
    return max(items, key=lambda s: SEVERITY_RANK[s]) if items else None


__all__ = ["SeverityContext", "compute_severity", "max_severity", "SEVERITY_ORDER"]
