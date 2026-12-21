"""Findings exports: detailed JSON and CSV (same information; nested values serialised as compact JSON)."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any

CSV_COLUMNS = ["finding_id", "finding_name", "category", "attack_name", "threat_scenario", "affected_layer",
               "location", "affected_asset", "severity", "status", "description", "evidence", "security_impact",
               "recommendation", "references"]
FINDINGS_REPORT_SCHEMA = "qsafe-findings/1.0"
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _compact_location(loc: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in (loc or {}).items() if v not in (None, "", [])}


def _cell(v: Any) -> str:
    if v is None:
        s = ""
    elif isinstance(v, (dict, list)):
        s = json.dumps(v, sort_keys=True, default=str, separators=(",", ":"))
    else:
        s = str(v)
    # CSV/formula-injection guard for spreadsheet consumers
    if s.startswith(_FORMULA_PREFIXES):
        s = "'" + s
    return s


def findings_csv(findings: list[dict[str, Any]], data_classification: str | None = None) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\n")
    # sample scans get one extra trailing column so every row is visibly SYNTHETIC / DEMO DATA
    w.writerow(CSV_COLUMNS + (["data_label"] if data_classification else []))
    for f in findings:
        row = dict(f)
        row["location"] = _compact_location(f.get("location") or {})
        w.writerow([_cell(row.get(c)) for c in CSV_COLUMNS] + (["SYNTHETIC / DEMO DATA"] if data_classification else []))
    return ("﻿" + buf.getvalue()).encode("utf-8")   # BOM so Excel opens UTF-8 correctly


def findings_json(scan: dict[str, Any], findings: list[dict[str, Any]], generated_at: datetime) -> bytes:
    doc = {
        "schema_version": FINDINGS_REPORT_SCHEMA,
        "generated_at": generated_at.isoformat(),
        "scan_id": scan["id"], "scan_status": scan["status"],
        "scan_started_at": scan["started_at"].isoformat() if scan.get("started_at") else None,
        "scan_finished_at": scan["finished_at"].isoformat() if scan.get("finished_at") else None,
        "finding_count": len(findings),
        "findings": findings,
    }
    if scan.get("data_classification"):
        doc = {"data_classification": scan["data_classification"], "data_label": "SYNTHETIC / DEMO DATA", **doc}
    return json.dumps(doc, indent=2, default=str).encode("utf-8")
