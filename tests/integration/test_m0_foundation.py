"""M0 (QuantumCyberSafe 31-endpoint plan): router aggregation and product branding."""
from __future__ import annotations

from fastapi.routing import APIRoute

from app.cbom.generator import TOOL_NAME, TOOL_VENDOR
from app.core.config import Settings


def _ops(routes, prefix: str = "") -> set[tuple[str, str]]:
    return {(m, prefix + r.path) for r in routes if isinstance(r, APIRoute) for m in r.methods}


def test_every_v1_operation_is_served_through_the_aggregator(client):
    import importlib
    import json
    import pkgutil
    from pathlib import Path

    import app.api.v1 as v1
    spec = client.get("/api/v1/openapi.json").json()
    served = {(m.upper(), p) for p, ops in spec["paths"].items() for m in ops if p.startswith("/api/v1/")}
    modules = [importlib.import_module(f"app.api.v1.{m.name}") for m in pkgutil.iter_modules(v1.__path__)]
    expected = set().union(*(_ops(m.router.routes, "/api/v1") for m in modules if hasattr(m, "router")))
    assert served == expected                       # every router module is mounted, nothing else is
    frozen = Path(__file__).resolve().parents[1] / "contract" / "snapshots_pre_m0_branding" / "openapi_schema.json"
    original = {(m.upper(), p) for p, ops in json.loads(frozen.read_text(encoding="utf-8"))["paths"].items()
                for m in ops if p.startswith("/api/v1/")}
    removed = {("GET", "/api/v1/license"), ("POST", "/api/v1/license/activate")}   # licensing intentionally removed
    assert len(original) >= 32 and original - removed <= served   # no other pre-existing operation was removed
    assert not removed & served


def test_product_name_is_quantumcybersafe(client):
    info = client.get("/api/v1/openapi.json").json()["info"]
    assert info["title"] == "QuantumCyberSafe CBOM API"
    assert "QSafe" not in info["title"] + info["description"]
    assert Settings().app_name == "QuantumCyberSafe CBOM Platform"
    assert (TOOL_NAME, TOOL_VENDOR) == ("QuantumCyberSafe CBOM Scanner", "QuantumCyberSafe")
