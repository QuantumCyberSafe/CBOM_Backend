"""Standalone HTML report rendering (Jinja2, autoescaped; data embedded as escaped JSON; no external assets)."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app import __version__
from app.cbom.generator import TOOL_NAME

_ENV = Environment(loader=FileSystemLoader(str(Path(__file__).parent / "templates")),
                   autoescape=select_autoescape(["html", "j2"]), trim_blocks=True, lstrip_blocks=True)

# Only these asset fields are embedded in the report (no observed raw values beyond what customers need).
_ASSET_FIELDS = ("asset_id", "asset_name", "asset_type", "algorithm", "key_size", "cryptographic_purpose", "location",
                 "source_collector", "quantum_classification", "classical_status", "evidence_status", "provider")


def _pct(v: Any) -> str:
    return "n/a" if v is None else f"{v}%"


def _fmt_dt(v: Any) -> str:
    if not v:
        return "n/a"
    if isinstance(v, str):
        try:
            v = datetime.fromisoformat(v)
        except ValueError:
            return v
    return v.strftime("%Y-%m-%d %H:%M")


def _duration(sec: Any) -> str:
    if sec is None:
        return "n/a"
    sec = int(round(float(sec)))
    if sec < 60:
        return f"{sec}s"
    m, s = divmod(sec, 60)
    if m < 60:
        return f"{m}m {s}s"
    h, m = divmod(m, 60)
    return f"{h}h {m}m"


def render_html(*, summary: dict[str, Any], findings: list[dict[str, Any]], assets: list[dict[str, Any]],
                pq: dict[str, Any], resources: list[dict[str, Any]], errors: list[dict[str, Any]],
                organization: str | None = None) -> bytes:
    slim_assets = [{k: a.get(k) for k in _ASSET_FIELDS} for a in assets]
    unassessed = [r for r in resources if r.get("status") in ("partial", "inaccessible", "unsupported", "skipped")]
    html = _ENV.get_template("report.html.j2").render(
        summary=summary, findings=findings, pq=pq, errors=errors, unassessed=unassessed, organization=organization,
        payload={"summary": summary, "findings": findings, "assets": slim_assets, "pq": pq},
        tool_name=TOOL_NAME, tool_version=__version__, pct=_pct, fmt_dt=_fmt_dt, duration=_duration)
    return html.encode("utf-8")
