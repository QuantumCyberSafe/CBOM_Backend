"""Scan orchestration: collect -> normalise -> assess -> findings -> persist -> PQ -> CBOM -> reports -> (AI).

Runs inside a Celery worker, a background thread or inline (tests). Guarantees:
  * a provider failure never aborts the scan (per-provider status is recorded);
  * cancellation is cooperative (collectors poll ``cancel_requested``);
  * decrypted credentials live only in memory for the duration of the provider run and ephemeral
    credential references are deleted when the scan ends;
  * timestamps are real (scan start/finish and per-resource observation times), never synthesised;
  * scan completion does not depend on the AI service.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.logging import scan_id_var
from app.core.security import get_credential_cipher
from app.engine.assessment import assess
from app.engine.findings.engine import evaluate
from app.engine.findings.rules import EngineContext
from app.engine.normalization import normalize
from app.engine.threat_detection import analyze, load_policy
from app.models.asset import CryptoAsset
from app.models.configuration import CredentialReference
from app.models.evidence import EvidenceRecord
from app.models.finding import Finding
from app.models.report import CbomRecord, ReportRecord
from app.models.scan import CollectionError, DiscoveredResource, ProviderRun, ScanJob, ScanStatusHistory
from app.models.threat import SecurityEventRecord, ThreatDetectionRecord
from app.models.user import Tenant
from app.scanners.base import CollectionContext, CollectionResult, ErrorRecord
from app.scanners.registry import get_collector_class
from app.schemas.enums import Provider, ProviderRunStatus, ResourceStatus, ScanStatus
from app.services.outputs import build_outputs, sha256

log = logging.getLogger("qsafe.scan")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def set_status(db: Session, scan: ScanJob, status: ScanStatus | str, phase: str | None = None,
               message: str | None = None, progress: float | None = None) -> None:
    scan.status = status.value if isinstance(status, ScanStatus) else status
    if phase is not None:
        scan.phase = phase
    if progress is not None:
        scan.progress_pct = round(progress, 1)
    db.add(ScanStatusHistory(scan_id=scan.id, status=scan.status, phase=scan.phase, message=message))
    db.commit()


class ScanRunner:
    def __init__(self, session_factory: sessionmaker, settings: Settings | None = None,
                 client_factories: dict[str, Any] | None = None):
        self.sf = session_factory
        self.settings = settings or get_settings()
        self.client_factories = client_factories or {}   # test injection: provider -> client factory

    # ----------------------------------------------------------------- helpers --
    def _cancel_requested(self, scan_id: str) -> bool:
        with self.sf() as db:
            return bool(db.scalar(select(ScanJob.cancel_requested).where(ScanJob.id == scan_id)))

    def _credentials(self, db: Session, tenant_id: str, ref_id: str | None) -> dict[str, Any]:
        if not ref_id:
            return {}
        ref = db.get(CredentialReference, ref_id)
        if ref is None or ref.tenant_id != tenant_id:
            raise LookupError("credential reference not found")
        return get_credential_cipher().decrypt(ref.encrypted_bundle)

    def _run_provider(self, scan_id: str, tenant_id: str, entry: dict[str, Any]) -> CollectionResult:
        provider = Provider(entry["provider"])
        cls = get_collector_class(provider)
        started = _now()
        try:
            if entry.get("auth_method") == "fixture" and not (
                    self.settings.enable_fixture_providers
                    or (entry.get("sample_fixture") and self.settings.sample_scans_enabled)):
                # sample_fixture is set only by sample_service (server-pinned synthetic fixtures)
                raise PermissionError("fixture providers are disabled on this server")
            with self.sf() as db:
                creds = self._credentials(db, tenant_id, entry.get("credential_ref_id"))
            collector = cls(settings=entry.get("settings") or {}, credentials=creds,
                            auth_method=entry.get("auth_method") or "", app_settings=self.settings,
                            label=entry.get("label"), client_factory=self.client_factories.get(provider.value))
        except Exception as exc:  # noqa: BLE001
            msg = "Provider could not be initialised" + (
                " (fixture providers disabled)" if isinstance(exc, PermissionError) else
                " (credentials unavailable)" if isinstance(exc, LookupError) else "")
            return CollectionResult(provider=provider, label=entry.get("label"), status=ProviderRunStatus.FAILED,
                                    started_at=started, finished_at=_now(), assets=[], resources=[],
                                    errors=[ErrorRecord(provider.value, "initialise", "configuration_error", msg)],
                                    limitations=[], message=msg, provider_config_id=entry.get("provider_config_id"))
        ctx = CollectionContext(provider=provider, collector_name=cls.collector_name, scan_id=scan_id,
                                cancel_check=lambda: self._cancel_requested(scan_id),
                                secrets_for_redaction=collector.secret_values(), app_settings=self.settings)
        try:
            result = collector.run(ctx)
        finally:
            creds.clear()
            collector.credentials = {}
        result.provider_config_id = entry.get("provider_config_id")
        return result

    # --------------------------------------------------------------------- run --
    def run(self, scan_id: str) -> str:
        token = scan_id_var.set(scan_id)
        t0 = time.monotonic()
        try:
            return self._run(scan_id, t0)
        except Exception as exc:  # noqa: BLE001 - last-resort guard: record failure without internals
            log.error("scan failed", extra={"error_type": type(exc).__name__})
            with self.sf() as db:
                scan = db.get(ScanJob, scan_id)
                if scan is not None and scan.status not in ("completed", "partial", "cancelled"):
                    scan.finished_at = _now()
                    scan.duration_seconds = round(time.monotonic() - t0, 3)
                    scan.error_summary = "The scan failed due to an internal error."
                    set_status(db, scan, ScanStatus.FAILED, phase="failed", message=scan.error_summary)
            self._cleanup_ephemeral(scan_id)
            return ScanStatus.FAILED.value
        finally:
            scan_id_var.reset(token)

    def _run(self, scan_id: str, t0: float) -> str:
        with self.sf() as db:
            scan = db.get(ScanJob, scan_id)
            if scan is None:
                return "missing"
            if scan.status != ScanStatus.QUEUED.value:
                return scan.status
            if scan.cancel_requested:
                scan.finished_at = _now()
                set_status(db, scan, ScanStatus.CANCELLED, phase="cancelled", message="Cancelled before start")
                self._cleanup_ephemeral(scan_id)
                return ScanStatus.CANCELLED.value
            scan.started_at = _now()
            set_status(db, scan, ScanStatus.RUNNING, phase="collecting", progress=5, message="Collection started")
            tenant_id = scan.tenant_id
            entries = [e for e in (scan.configuration_snapshot or {}).get("providers", []) if e.get("enabled", True)]
            tenant = db.get(Tenant, tenant_id)
            organization = tenant.name if tenant else None
            data_classification = (scan.options or {}).get("data_classification") \
                if (scan.options or {}).get("kind") == "sample" else None

        # ---- collection (parallel, per provider) ----------------------------------
        indexed: list[tuple[int, CollectionResult]] = []
        lock = threading.Lock()
        done = 0
        with ThreadPoolExecutor(max_workers=max(1, min(self.settings.max_parallel_collectors, len(entries) or 1)),
                                thread_name_prefix="collector") as pool:
            futures = {pool.submit(self._run_provider, scan_id, tenant_id, e): i for i, e in enumerate(entries)}
            for fut in as_completed(futures):
                res = fut.result()
                with lock:
                    indexed.append((futures[fut], res))
                    done += 1
                with self.sf() as db:
                    scan = db.get(ScanJob, scan_id)
                    scan.progress_pct = round(5 + 60 * done / max(1, len(entries)), 1)
                    db.add(ScanStatusHistory(scan_id=scan_id, status=scan.status, phase="collecting",
                                             message=f"{res.provider.value} collection {res.status.value}"))
                    db.commit()
        # deterministic order (configuration order), independent of thread completion order. Keyed by the
        # entry's index, so several entries for the same provider (ad-hoc scans) also keep their order (G-10).
        results: list[CollectionResult] = [r for _, r in sorted(indexed, key=lambda x: x[0])]
        cancelled = self._cancel_requested(scan_id) or any(r.status == ProviderRunStatus.CANCELLED for r in results)

        # ---- engine ---------------------------------------------------------------
        with self.sf() as db:
            scan = db.get(ScanJob, scan_id)
            set_status(db, scan, scan.status, phase="analysing", progress=70, message="Normalising and assessing")
            started_at = _aware(scan.started_at)
        all_assets = normalize([a for r in results for a in r.assets])
        assess(all_assets)
        resources = [x for r in results for x in r.resources]
        errors = [x for r in results for x in r.errors]
        findings = evaluate(all_assets, resources, EngineContext(
            now=started_at, cert_expiry_warning_days=self.settings.cert_expiry_warning_days))
        events = [x for r in results for x in r.events]
        threat = analyze(events, [x for r in results for x in r.telemetry], all_assets,
                         load_policy(self.settings.threat_detection_policy))

        # ---- final status -----------------------------------------------------------
        statuses = [r.status for r in results]
        if cancelled:
            final = ScanStatus.CANCELLED
        elif not results or all(s == ProviderRunStatus.FAILED for s in statuses):
            final = ScanStatus.FAILED
        elif any(s in (ProviderRunStatus.FAILED, ProviderRunStatus.PARTIAL) for s in statuses) or any(
                r.status in (ResourceStatus.INACCESSIBLE, ResourceStatus.PARTIAL) for r in resources):
            final = ScanStatus.PARTIAL
        else:
            final = ScanStatus.COMPLETED
        finished = _now()

        # ---- persistence + outputs ---------------------------------------------------
        provider_run_dicts = []
        for r in results:
            c = r.counts()
            provider_run_dicts.append({
                "provider": r.provider.value, "label": r.label, "status": r.status.value,
                "provider_config_id": r.provider_config_id, "started_at": r.started_at, "finished_at": r.finished_at,
                "resources_discovered": len(r.resources), "resources_inspected": c["inspected"],
                "resources_partial": c["partial"], "resources_inaccessible": c["inaccessible"],
                "resources_unsupported": c["unsupported"] + c["skipped"], "assets_found": len(r.assets),
                "message": r.message, "limitations": r.limitations})
        scan_meta = {"id": scan_id, "status": final.value, "started_at": started_at, "finished_at": finished,
                     "duration_seconds": round(time.monotonic() - t0, 3)}
        if data_classification:
            scan_meta["data_classification"] = data_classification
        with self.sf() as db:
            scan = db.get(ScanJob, scan_id)
            scan_meta["name"] = scan.name
            self._persist(db, scan, provider_run_dicts, resources, errors, all_assets, findings)
            self._persist_threats(db, scan, events, threat)
            set_status(db, scan, scan.status, phase="reporting", progress=85, message="Generating CBOM and reports")
            outputs = build_outputs(scan=scan_meta, assets=all_assets, findings=findings,
                                    provider_runs=provider_run_dicts, resources=resources, errors=errors,
                                    app_settings=self.settings, organization=organization, threat=threat)
            cbom_bytes = outputs.files["cbom"][2]
            db.add(CbomRecord(scan_id=scan_id, tenant_id=scan.tenant_id, serial_number=outputs.cbom["serialNumber"],
                              spec_version="1.6", document=outputs.cbom,
                              validation_status="valid" if outputs.cbom_validation["valid"] else "invalid",
                              validation_errors=outputs.cbom_validation["errors"], sha256=sha256(cbom_bytes)))
            for rtype, (fname, ctype, content) in outputs.files.items():
                if rtype == "cbom":
                    continue
                db.add(ReportRecord(scan_id=scan_id, tenant_id=scan.tenant_id, report_type=rtype, file_name=fname,
                                    content_type=ctype, content=content, sha256=sha256(content),
                                    size_bytes=len(content), metadata_={"generated_for_status": final.value}))
            scan.summary = {**outputs.summary, "pq_readiness_detail": outputs.pq,
                            "risk_dimensions": outputs.risk_dimensions,
                            "threat_detection": {**(outputs.threat_summary or {}), "telemetry_sources": [
                                t.model_dump(mode="json") for t in threat.telemetry]}}
            scan.finished_at = finished
            scan.duration_seconds = scan_meta["duration_seconds"]
            if final == ScanStatus.FAILED:
                scan.error_summary = "All providers failed; see provider runs and collection errors."
            set_status(db, scan, final, phase="finished", progress=100,
                       message=f"Scan {final.value}: {len(all_assets)} assets, {len(findings)} findings")
        self._cleanup_ephemeral(scan_id)

        # ---- optional AI (never affects scan status) ------------------------------------
        if self.settings.ai_auto_generate and self.settings.ai_enabled and final != ScanStatus.CANCELLED and findings:
            try:
                from app.services.recommendation_service import generate_recommendations
                with self.sf() as db:
                    scan = db.get(ScanJob, scan_id)
                    generate_recommendations(db, scan, settings=self.settings)
            except Exception as exc:  # noqa: BLE001
                log.warning("AI recommendation generation failed", extra={"error_type": type(exc).__name__})
        return final.value

    def _persist(self, db: Session, scan: ScanJob, runs: list[dict[str, Any]], resources, errors, assets,
                 findings) -> None:
        tid, sid = scan.tenant_id, scan.id
        for r in runs:
            db.add(ProviderRun(scan_id=sid, tenant_id=tid, **{k: r[k] for k in (
                "provider_config_id", "provider", "label", "status", "started_at", "finished_at",
                "resources_discovered", "resources_inspected", "resources_partial", "resources_inaccessible",
                "resources_unsupported", "assets_found", "message", "limitations")}))
        for x in resources:
            db.add(DiscoveredResource(scan_id=sid, tenant_id=tid, provider=x.provider, resource_type=x.resource_type,
                                      resource_id=x.resource_id, name=(x.name or "")[:300] or None,
                                      status=x.status.value, detail=x.detail, location=x.location,
                                      observed_at=x.observed_at))
        for e in errors:
            db.add(CollectionError(scan_id=sid, tenant_id=tid, provider=e.provider, resource_id=e.resource_id,
                                   operation=e.operation, error_type=e.error_type, message=e.message,
                                   retryable=e.retryable, occurred_at=e.occurred_at))
        for a in assets:
            d = a.model_dump(mode="python", by_alias=True)
            db.add(CryptoAsset(
                scan_id=sid, tenant_id=tid, asset_id=a.asset_id, asset_type=a.asset_type.value,
                asset_name=a.asset_name, algorithm=(a.algorithm or None) and a.algorithm[:120],
                algorithm_family=a.algorithm_family, key_size=a.key_size, curve=a.curve,
                hash_algorithm=a.hash_algorithm, signature_algorithm=(a.signature_algorithm or None)
                and a.signature_algorithm[:120], mode=a.mode, cryptographic_purpose=a.cryptographic_purpose.value,
                provider=a.provider.value, affected_layer=a.affected_layer.value,
                location=a.location.model_dump(mode="json", by_alias=True),
                certificate_metadata=a.certificate_metadata.model_dump(mode="json") if a.certificate_metadata else None,
                validity_start=a.validity_start, validity_end=a.validity_end,
                rotation_policy=a.rotation_policy.model_dump(mode="json") if a.rotation_policy else None,
                encryption_configuration=a.encryption_configuration.model_dump(mode="json")
                if a.encryption_configuration else None,
                protocol=a.protocol.model_dump(mode="json") if a.protocol else None,
                key_metadata=a.key_metadata.model_dump(mode="json") if a.key_metadata else None,
                attributes=_jsonable(d["attributes"]), occurrences=_jsonable(a.occurrences),
                exposure=a.exposure.value, source_collector=a.source_collector,
                evidence_status=a.evidence_status.value, evidence_source=a.evidence_source,
                collection_time=a.collection_time,
                classical_status=a.classical_status.value if a.classical_status else None,
                quantum_classification=a.quantum_classification.value, nist_quantum_level=a.nist_quantum_level,
                classical_security_bits=a.classical_security_bits, raw_metadata_reference=a.raw_metadata_reference,
                observed_values=_jsonable(a.observed_values)))
        for f in findings:
            fd = f.model_dump(mode="json")
            ev = f.evidence
            db.add(Finding(
                scan_id=sid, tenant_id=tid, finding_id=f.finding_id, rule_id=f.rule_id, finding_name=f.finding_name,
                category=f.category, attack_name=f.attack_name, threat_scenario=f.threat_scenario,
                threat_mapping_id=f.threat_mapping_id, affected_layer=f.affected_layer, provider=f.provider,
                location=fd["location"], affected_asset=fd["affected_asset"], asset_id=f.affected_asset.asset_id,
                severity=f.severity.value, status=f.status.value, description=f.description,
                security_impact=f.security_impact, recommendation=f.recommendation, references=fd["references"],
                evidence=fd["evidence"], evidence_id=ev.evidence_id, severity_rationale=f.severity_rationale,
                cwe=f.cwe))
            db.add(EvidenceRecord(
                scan_id=sid, tenant_id=tid, evidence_id=ev.evidence_id, finding_id=f.finding_id,
                asset_id=f.affected_asset.asset_id, collector_name=ev.collector_name or "unknown",
                source=ev.source or "unknown", observed_value=fd["evidence"]["observed_value"],
                expected_value=fd["evidence"]["expected_value"], collection_time=ev.collection_time,
                confidence=ev.confidence.value, related_resource=ev.related_resource,
                collection_status=ev.collection_status))
        db.flush()

    def _persist_threats(self, db: Session, scan: ScanJob, events, threat) -> None:
        tid, sid = scan.tenant_id, scan.id
        for e in events:
            d = e.model_dump(mode="json")
            db.add(SecurityEventRecord(
                scan_id=sid, tenant_id=tid, event_id=e.event_id, provider=e.provider, source=e.source, kind=e.kind,
                event_time=e.event_time, event_type=(e.event_type or None) and e.event_type[:200],
                classification=e.provider_classification.value if e.provider_classification else None,
                severity=e.severity.value, actor=(e.actor or None) and e.actor[:300],
                source_ip=(e.source_ip or None) and e.source_ip[:64], outcome=e.outcome, resource_id=e.resource_id,
                data=d))
        for det in threat.detections:
            db.add(ThreatDetectionRecord(
                scan_id=sid, tenant_id=tid, detection_id=det.detection_id, detector_id=det.detector_id,
                classification=det.classification.value, severity=det.severity.value, category=det.category[:60],
                title=det.title[:400], provider=det.provider[:20], first_seen=det.first_seen, last_seen=det.last_seen,
                event_count=det.event_count, data=det.customer_view()))
        db.flush()

    def _cleanup_ephemeral(self, scan_id: str) -> None:
        try:
            with self.sf() as db:
                db.execute(delete(CredentialReference).where(CredentialReference.ephemeral.is_(True),
                                                             CredentialReference.scan_job_id == scan_id))
                db.commit()
        except Exception as exc:  # noqa: BLE001
            log.warning("ephemeral credential cleanup failed", extra={"error_type": type(exc).__name__})


def _jsonable(v: Any) -> Any:
    import json
    return json.loads(json.dumps(v, default=str))


def run_scan(scan_id: str, client_factories: dict[str, Any] | None = None) -> str:
    from app.database.session import get_sessionmaker
    return ScanRunner(get_sessionmaker(), client_factories=client_factories).run(scan_id)
