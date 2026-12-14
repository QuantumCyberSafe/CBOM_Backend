"""NIST compliance alignment (evidence-based; not a certification)."""
from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query

from app.api.deps import DB, CurrentUser, Paging, paged
from app.services import compliance_service as svc

router = APIRouter(tags=["compliance"])


@router.get("/compliance/nist", summary="NIST control alignment of one scan (default: latest full scan)")
def compliance_nist(p: CurrentUser, db: DB,
                    scan_id: Annotated[str | None, Query(max_length=64, pattern=r"^[A-Za-z0-9-]+$")] = None,
                    status: Literal["pass", "fail", "insufficient_evidence", "not_applicable"] | None = None) -> dict:
    res = svc.nist(db, p.tenant_id, scan_id)
    if status:
        res["controls"] = [c for c in res["controls"] if c["status"] == status]
    return res


_LABELS = {"pass": "Aligned", "fail": "Gaps found", "insufficient_evidence": "Insufficient evidence",
           "not_applicable": "Not applicable"}


def _evidence_text(c: dict) -> str:
    ev = c["evidence"]
    if ev["finding_ids"]:
        return f"{len(ev['finding_ids'])} finding(s): {', '.join(ev['finding_ids'][:5])}"
    if c["status"] == "pass":
        return f"{len(ev['asset_ids'])} asset(s) assessed without findings"
    return c["reason"]


@router.get("/compliance/summary", summary="NIST alignment summary (same data as /compliance/nist)")
def compliance_summary(p: CurrentUser, db: DB,
                       scan_id: Annotated[str | None, Query(max_length=64, pattern=r"^[A-Za-z0-9-]+$")] = None) -> dict:
    res = svc.nist(db, p.tenant_id, scan_id)
    s = res["summary"]
    score = s["score"]
    label = ("No evidence" if score is None else "Aligned" if score == 100 else
             "Partially aligned" if score >= 50 else "Significant gaps")
    items = [{"id": c["id"], "label": c["control"], "status": c["status"], "detail": c["reason"]}
             for c in res["controls"]]
    return {"score": score, "label": label, "next_audit_date": None, "items": items, "summary": s,
            "scan": res["scan"], "catalogue_version": res["catalogue_version"], "disclaimer": res["disclaimer"]}


@router.get("/compliance/controls", summary="NIST controls, paginated (same data as /compliance/nist)")
def compliance_controls(p: CurrentUser, db: DB, pg: Paging,
                        scan_id: Annotated[str | None, Query(max_length=64, pattern=r"^[A-Za-z0-9-]+$")] = None,
                        status: Literal["pass", "fail", "insufficient_evidence", "not_applicable"] | None = None,
                        framework: Annotated[str | None, Query(max_length=80)] = None) -> dict:
    res = svc.nist(db, p.tenant_id, scan_id)
    rows = [c for c in res["controls"] if (not status or c["status"] == status)
            and (not framework or framework.lower() in c["framework"].lower())]
    page = rows[pg.offset:pg.offset + pg.page_size]
    out = paged([{**c, "status_label": _LABELS[c["status"]], "evidence": _evidence_text(c),
                  "evidence_detail": c["evidence"]} for c in page], len(rows), pg)
    out["scan"] = res["scan"]
    return out
