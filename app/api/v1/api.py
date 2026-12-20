"""Aggregates every ``/api/v1`` router. ``app.main`` mounts :data:`api_router` under the ``/api/v1`` prefix.

Order matters only for paths that could match more than one route; routers are included in the same order the
application has always used (auth, scans, dashboard) so the route table and OpenAPI output stay identical.
New feature routers are appended below.
"""
from __future__ import annotations

from fastapi import APIRouter

from app.api.v1 import (auth, cbom, cloud_security, connectors, crypto_agility, dashboard, migration, policies, risk, scans,
                        threat_intelligence, tls, compliance, public_forms, reports)

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(scans.router)
api_router.include_router(dashboard.router)
api_router.include_router(connectors.router)
api_router.include_router(cbom.router)
api_router.include_router(risk.router)
api_router.include_router(tls.router)
api_router.include_router(crypto_agility.router)
api_router.include_router(migration.router)
api_router.include_router(threat_intelligence.router)
api_router.include_router(policies.router)
api_router.include_router(compliance.router)
api_router.include_router(reports.router)
api_router.include_router(public_forms.router)
api_router.include_router(cloud_security.router)
