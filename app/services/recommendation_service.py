"""AI remediation recommendations with deterministic fallback and provenance.

The deterministic findings remain the source of truth: recommendations are stored separately, keyed by
finding_id, never modify findings and never carry severity. If Groq is disabled, unavailable, rate limited
or returns invalid output, a deterministic recommendation (built from the rule's own guidance) is stored
with ``source="deterministic_fallback"``.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.ai.groq_client import AIUnavailable, GroqClient
from app.ai.prompts import PROMPT_VERSION, SYSTEM_PROMPT, user_prompt
from app.ai.response_validator import AIRecommendationContent, validate_ai_response
from app.ai.sanitizer import input_hash, sanitize_finding
from app.core.config import Settings, get_settings
from app.models.finding import Finding
from app.models.recommendation import AIRecommendation
from app.models.scan import ScanJob
from app.schemas.finding import FindingOut

log = logging.getLogger("qsafe.ai")
PRIORITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "low",
            "unknown": "low"}


def finding_customer_dict(f: Finding) -> dict[str, Any]:
    return FindingOut.model_validate(f, from_attributes=True).model_dump(mode="json")


def deterministic_recommendation(f: dict[str, Any]) -> dict[str, Any]:
    steps = ["Re-run the scan after the change and confirm this finding no longer appears."]
    if f["status"] in ("unknown", "not_assessed"):
        steps = ["Provide the required read-only access or data, then re-scan to assess this item."]
    content = AIRecommendationContent(
        finding_id=f["finding_id"],
        explanation=f["description"] if len(f["description"]) >= 10 else f"{f['finding_name']}: {f['description']}",
        threat_analysis=f"{f['attack_name']}: {f['threat_scenario']}",
        security_impact=f["security_impact"],
        recommendations=[{"priority": PRIORITY.get(f["severity"], "low"), "action": f["recommendation"],
                          "technical_guidance": "", "validation_steps": steps}],
        references=[{"title": r.get("title", ""), "url": r.get("url")} for r in (f.get("references") or [])][:10],
        limitations=["Generated from the scanner's deterministic rule guidance (AI not used for this item)."])
    return content.model_dump(mode="json")


def _store(db: Session, scan: ScanJob, finding_id: str, *, source: str, status: str, content: dict[str, Any],
           model: str | None, ihash: str | None, error: str | None) -> None:
    db.execute(delete(AIRecommendation).where(AIRecommendation.scan_id == scan.id,
                                              AIRecommendation.finding_id == finding_id))
    db.add(AIRecommendation(scan_id=scan.id, tenant_id=scan.tenant_id, finding_id=finding_id, source=source,
                            status=status, model=model, prompt_version=PROMPT_VERSION if source == "groq" else None,
                            input_hash=ihash, content=content, error=error,
                            generated_at=datetime.now(timezone.utc)))


def generate_recommendations(db: Session, scan: ScanJob, *, finding_ids: list[str] | None = None,
                             settings: Settings | None = None, client: GroqClient | None = None) -> dict[str, int]:
    settings = settings or get_settings()
    q = select(Finding).where(Finding.scan_id == scan.id, Finding.tenant_id == scan.tenant_id)
    if finding_ids:
        q = q.where(Finding.finding_id.in_(finding_ids))
    findings = [finding_customer_dict(f) for f in db.scalars(q.order_by(Finding.finding_id))]
    # AI is spent on actionable items; informational / unknown / not-assessed get deterministic guidance.
    ai_candidates = [f for f in findings if f["status"] in ("confirmed_weakness", "potential_risk")]
    if (scan.options or {}).get("kind") == "sample":
        ai_candidates = []          # SYNTHETIC / DEMO sample scans: deterministic guidance only (no AI quota spent)
    stats = {"groq": 0, "fallback": 0, "total": len(findings)}
    ai_done: set[str] = set()
    own_client = None
    if ai_candidates and (client is not None or settings.ai_enabled):
        try:
            own_client = client or GroqClient(settings)
            size = max(1, settings.groq_max_findings_per_request)
            for i in range(0, len(ai_candidates), size):
                batch = ai_candidates[i:i + size]
                sanitized = [sanitize_finding(f) for f in batch]
                ihash = input_hash(sanitized)
                try:
                    data = own_client.chat_json(SYSTEM_PROMPT, user_prompt(sanitized))
                except AIUnavailable as exc:
                    log.warning("AI batch unavailable", extra={"reason": str(exc)[:120]})
                    for f in batch:
                        _store(db, scan, f["finding_id"], source="deterministic_fallback", status="fallback",
                               content=deterministic_recommendation(f), model=None, ihash=None,
                               error="AI service unavailable")
                        ai_done.add(f["finding_id"])
                        stats["fallback"] += 1
                    continue
                valid, problems = validate_ai_response(data, {f["finding_id"] for f in batch})
                for f in batch:
                    item = valid.get(f["finding_id"])
                    if item is not None:
                        _store(db, scan, f["finding_id"], source="groq", status="completed",
                               content=item.model_dump(mode="json"), model=own_client.model, ihash=ihash, error=None)
                        stats["groq"] += 1
                    else:
                        _store(db, scan, f["finding_id"], source="deterministic_fallback", status="fallback",
                               content=deterministic_recommendation(f), model=None, ihash=None,
                               error="AI response missing or failed validation")
                        stats["fallback"] += 1
                    ai_done.add(f["finding_id"])
                if problems:
                    log.warning("AI response issues", extra={"count": len(problems)})
        except AIUnavailable:
            pass
        finally:
            if own_client is not None and client is None:
                own_client.close()
    for f in findings:
        if f["finding_id"] not in ai_done:
            _store(db, scan, f["finding_id"], source="deterministic_fallback", status="fallback",
                   content=deterministic_recommendation(f), model=None, ihash=None,
                   error=None if not settings.ai_enabled else None)
            stats["fallback"] += 1
    db.commit()
    return stats
