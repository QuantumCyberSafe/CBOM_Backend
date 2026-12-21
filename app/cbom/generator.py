"""CycloneDX 1.6 CBOM generation from normalized assets and findings.

Mapping (see docs/ARCHITECTURE.md §CBOM):
  * every distinct algorithm (by canonical name + parameters) -> component type ``cryptographic-asset``,
    ``assetType=algorithm`` with primitive / mode / curve / security levels / OID when known
  * certificates  -> ``assetType=certificate`` (subject/issuer/validity, refs to signature & key algorithms)
  * protocols     -> ``assetType=protocol`` (tls/ssh, versions, cipher suites)
  * keys / keystores / KMS containers / secret metadata / encryption configuration
                  -> ``assetType=related-crypto-material``
  * libraries     -> component type ``library`` (purl, version)
  * findings      -> ``vulnerabilities`` (id = finding id, ratings, CWEs, recommendation, affects)
Only collected values are emitted; unknown values are omitted, never guessed. Secret values and key
material are never part of the model and therefore never appear in the CBOM. Internal rule identifiers and
severity rationale are not included.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any

from app import __version__
from app.engine.algorithms import AlgorithmProfile, identify, parse_cipher_suite
from app.schemas.asset import NormalizedAsset
from app.schemas.enums import AssetType
from app.schemas.finding import FindingRecord

TOOL_NAME = "QuantumCyberSafe CBOM Scanner"
TOOL_VENDOR = "QuantumCyberSafe"
PRIMITIVES = {'drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash', 'pke', 'xof', 'kdf', 'key-agree',
              'kem', 'ae', 'combiner', 'other', 'unknown'}
MODES = {'cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr'}
FUNCTIONS = {
    "pke": ["encrypt", "decrypt"], "signature": ["sign", "verify"], "key-agree": ["keygen"],
    "kem": ["encapsulate", "decapsulate", "keygen"], "block-cipher": ["encrypt", "decrypt"],
    "stream-cipher": ["encrypt", "decrypt"], "ae": ["encrypt", "decrypt", "tag"], "hash": ["digest"],
    "mac": ["tag"], "kdf": ["keyderive"], "drbg": ["generate"],
}
SEVERITY_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "info",
                "unknown": "unknown"}


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _prop(name: str, value: Any) -> dict[str, str] | None:
    if value is None or value == "" or value == []:
        return None
    return {"name": f"qsafe:{name}", "value": str(value)}


class _Builder:
    def __init__(self) -> None:
        self.components: dict[str, dict[str, Any]] = {}
        self.deps: dict[str, set[str]] = {}

    # ------------------------------------------------------------ algorithms --
    def algorithm(self, p: AlgorithmProfile, raw: str | None = None) -> str:
        name = p.name if p.recognized else (raw or p.name)
        ref = "crypto/algorithm/" + hashlib.sha256(
            f"{name}|{p.key_size}|{p.curve}|{p.mode}".encode()).hexdigest()[:16]
        if ref in self.components:
            return ref
        primitive = p.primitive if p.primitive in PRIMITIVES else ("unknown" if not p.recognized else "other")
        if primitive == "block-cipher" and (p.mode or "").lower() in ("gcm", "ccm"):
            primitive = "ae"
        ap: dict[str, Any] = {"primitive": primitive, "executionEnvironment": "unknown",
                              "implementationPlatform": "unknown"}
        if p.key_size and primitive not in ("hash",):
            ap["parameterSetIdentifier"] = str(p.key_size)
        if p.curve:
            ap["curve"] = p.curve
        if p.mode:
            ap["mode"] = p.mode.lower() if p.mode.lower() in MODES else "other"
        if primitive in FUNCTIONS:
            ap["cryptoFunctions"] = FUNCTIONS[primitive]
        if p.classical_bits is not None:
            ap["classicalSecurityLevel"] = int(p.classical_bits)
        if p.nist_quantum_level is not None:
            ap["nistQuantumSecurityLevel"] = int(p.nist_quantum_level)
        cp: dict[str, Any] = {"assetType": "algorithm", "algorithmProperties": ap}
        if p.oid:
            cp["oid"] = p.oid
        props = [x for x in (_prop("classical_status", p.classical_status.value),
                             _prop("quantum_classification", p.quantum.value if p.recognized else "unknown"),
                             _prop("algorithm_family", p.family if p.recognized else None)) if x]
        self.components[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                                "cryptoProperties": cp, "properties": props}
        return ref

    def dep(self, ref: str, on: str | None) -> None:
        if on and on != ref:
            self.deps.setdefault(ref, set()).add(on)


def _asset_ref(a: NormalizedAsset) -> str:
    return f"crypto/asset/{a.asset_id}"


def _occurrences(a: NormalizedAsset) -> list[dict[str, Any]]:
    occ = []
    for o in (a.occurrences or [a.location.compact()])[:50]:
        loc = o.get("file_path") or o.get("resource") or o.get("endpoint") or o.get("kubernetes_resource") or \
            o.get("host") or a.asset_name
        entry: dict[str, Any] = {"location": str(loc)[:1000]}
        if o.get("line_number"):
            entry["line"] = int(o["line_number"])
        if o.get("function"):
            entry["symbol"] = str(o["function"])[:200]
        ctx = ", ".join(f"{k}={v}" for k, v in o.items() if k not in ("file_path", "line_number", "function")
                        and v is not None)
        if ctx:
            entry["additionalContext"] = ctx[:1000]
        occ.append(entry)
    return occ


def _common_props(a: NormalizedAsset) -> list[dict[str, str]]:
    props = [_prop("asset_id", a.asset_id), _prop("asset_type", a.asset_type.value), _prop("provider", a.provider.value),
             _prop("layer", a.affected_layer.value), _prop("purpose", a.cryptographic_purpose.value),
             _prop("evidence_status", a.evidence_status.value), _prop("evidence_source", a.evidence_source),
             _prop("collector", a.source_collector), _prop("collection_time", _iso(a.collection_time)),
             _prop("exposure", a.exposure.value),
             _prop("classical_status", a.classical_status.value if a.classical_status else None),
             _prop("quantum_classification", a.quantum_classification.value)]
    for k, v in a.location.compact().items():
        props.append(_prop(f"location:{k}", v))
    if a.rotation_policy:
        props.append(_prop("rotation_status", a.rotation_policy.status))
        props.append(_prop("rotation_interval_days", a.rotation_policy.rotation_interval_days))
    if a.encryption_configuration:
        ec = a.encryption_configuration
        props += [_prop("encryption_enabled", ec.enabled), _prop("encryption_scope", ec.scope),
                  _prop("key_management", ec.key_management), _prop("https_only", ec.https_only),
                  _prop("minimum_tls_version", ec.minimum_tls_version)]
    return [p for p in props if p]


def _profile(a: NormalizedAsset, alg: str | None) -> AlgorithmProfile | None:
    if not alg:
        return None
    return identify(alg, key_size=a.key_size, curve=a.curve)


def _asset_component(b: _Builder, a: NormalizedAsset) -> dict[str, Any]:
    ref = _asset_ref(a)
    base: dict[str, Any] = {"bom-ref": ref, "name": a.asset_name[:250],
                            "evidence": {"occurrences": _occurrences(a)}, "properties": _common_props(a)}
    t = a.asset_type
    if t == AssetType.LIBRARY:
        base["type"] = "library"
        lib = a.attributes.get("library") or a.location.library or a.asset_name
        base["name"] = str(lib)[:250]
        if a.attributes.get("version"):
            base["version"] = str(a.attributes["version"])
        if a.attributes.get("purl"):
            base["purl"] = a.attributes["purl"]
        return base
    base["type"] = "cryptographic-asset"
    if t == AssetType.CERTIFICATE:
        cm = a.certificate_metadata
        cp: dict[str, Any] = {"certificateFormat": "X.509"}
        if cm:
            if cm.subject:
                cp["subjectName"] = cm.subject[:1000]
            if cm.issuer:
                cp["issuerName"] = cm.issuer[:1000]
        if a.validity_start:
            cp["notValidBefore"] = _iso(a.validity_start)
        if a.validity_end:
            cp["notValidAfter"] = _iso(a.validity_end)
        kp = _profile(a, a.algorithm or (cm.public_key_algorithm if cm else None))
        if kp:
            cp["subjectPublicKeyRef"] = b.algorithm(kp, a.algorithm)
            b.dep(ref, cp["subjectPublicKeyRef"])
        sig = a.signature_algorithm or (cm.signature_algorithm if cm else None)
        if sig:
            sp = identify(sig)
            cp["signatureAlgorithmRef"] = b.algorithm(sp, sig)
            b.dep(ref, cp["signatureAlgorithmRef"])
        base["cryptoProperties"] = {"assetType": "certificate", "certificateProperties": cp}
        if cm and cm.serial_number:
            base["properties"].append({"name": "qsafe:serial_number", "value": cm.serial_number})
        return base
    if t == AssetType.PROTOCOL and a.protocol is not None:
        pr = a.protocol
        ptype = pr.name if pr.name in ("tls", "ssh") else ("tls" if pr.name == "mtls" else "other")
        pp: dict[str, Any] = {"type": ptype}
        versions = pr.versions_accepted or ([pr.minimum_version] if pr.minimum_version else [])
        if versions:
            pp["version"] = ",".join(v.replace("TLS", "").replace("SSH", "") for v in versions)[:100]
        suites = []
        for s in pr.cipher_suites[:200]:
            refs = []
            if ptype == "tls":
                info = parse_cipher_suite(s)
                if info.cipher:
                    refs.append(b.algorithm(identify(info.cipher), info.cipher))
            else:
                refs.append(b.algorithm(identify(s), s))
            suites.append({"name": s, "algorithms": sorted(set(refs))})
            for r in refs:
                b.dep(ref, r)
        if suites:
            pp["cipherSuites"] = suites
        crypto_refs = []
        for k in pr.key_exchange + pr.host_key_algorithms + pr.macs:
            if k.upper() in ("TLS13", "UNKNOWN"):
                continue
            crypto_refs.append(b.algorithm(identify(k), k))
        if crypto_refs:
            pp["cryptoRefArray"] = sorted(set(crypto_refs))
            for r in crypto_refs:
                b.dep(ref, r)
        base["cryptoProperties"] = {"assetType": "protocol", "protocolProperties": pp}
        if pr.mode:
            base["properties"].append({"name": "qsafe:protocol_mode", "value": pr.mode})
        return base
    if t == AssetType.ALGORITHM or (t == AssetType.ENCRYPTION_CONFIGURATION and a.algorithm):
        p = _profile(a, a.algorithm)
        if p is not None:
            alg_ref = b.algorithm(p, a.algorithm)
            # usage site of an algorithm: keep as its own component (location-specific) referring to the algorithm
            base["cryptoProperties"] = {"assetType": "related-crypto-material",
                                        "relatedCryptoMaterialProperties": {"type": "other", "algorithmRef": alg_ref}}
            b.dep(ref, alg_ref)
            return base
    # keys, keystores, KMS containers, secret metadata, encryption configuration without algorithm
    km = a.key_metadata
    rtype = "other"
    if t == AssetType.KEY:
        kt = (km.key_type or "").lower() if km else ""
        rtype = "private-key" if kt == "private" else "secret-key" if kt in ("secret", "oct", "symmetric") or (
            a.algorithm or "").upper().startswith(("AES", "HMAC", "SYMMETRIC")) else "key"
    elif t == AssetType.SECRET_METADATA:
        rtype = "other"
    rp: dict[str, Any] = {"type": rtype}
    if km and km.key_id:
        rp["id"] = km.key_id[:500]
    if km and km.key_state:
        state = {"enabled": "active", "active": "active", "disabled": "suspended", "pending_deletion": "deactivated",
                 "destroyed": "destroyed", "pendingdeletion": "deactivated"}.get(km.key_state.lower())
        if state:
            rp["state"] = state
    if km and km.created:
        rp["creationDate"] = _iso(km.created)
    if a.validity_end:
        rp["expirationDate"] = _iso(a.validity_end)
    if a.key_size:
        rp["size"] = int(a.key_size)
    p = _profile(a, a.algorithm)
    if p is not None:
        rp["algorithmRef"] = b.algorithm(p, a.algorithm)
        b.dep(ref, rp["algorithmRef"])
    if km and km.protection_level:
        rp["securedBy"] = {"mechanism": km.protection_level}
    base["cryptoProperties"] = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rp}
    return base


def _vulnerability(f: FindingRecord, asset_refs: set[str]) -> dict[str, Any]:
    v: dict[str, Any] = {
        "bom-ref": f"finding/{f.finding_id}", "id": f.finding_id,
        "source": {"name": TOOL_NAME},
        "ratings": [{"source": {"name": TOOL_NAME}, "severity": SEVERITY_MAP[f.severity.value], "method": "other"}],
        "description": f"{f.finding_name}: {f.description}"[:4000],
        "detail": f"Threat scenario ({f.attack_name}): {f.threat_scenario} Impact: {f.security_impact}"[:4000],
        "recommendation": f.recommendation[:4000],
        "properties": [p for p in (_prop("finding_status", f.status.value), _prop("category", f.category),
                                   _prop("layer", f.affected_layer), _prop("provider", f.provider),
                                   _prop("confidence", f.evidence.confidence.value)) if p],
    }
    cwes = sorted({int(c.split("-")[1]) for c in f.cwe if c.startswith("CWE-") and c.split("-")[1].isdigit()})
    if cwes:
        v["cwes"] = cwes
    refs = [{"id": r.title[:200], "source": {"name": r.title[:200], **({"url": r.url} if r.url else {})}}
            for r in f.references if r.url]
    if refs:
        v["references"] = refs
    ref = f"crypto/asset/{f.affected_asset.asset_id}" if f.affected_asset.asset_id else None
    if ref and ref in asset_refs:
        v["affects"] = [{"ref": ref}]
    return v


def generate_cbom(*, scan_id: str, tenant_name: str | None, assets: list[NormalizedAsset],
                  findings: list[FindingRecord], scan_started: datetime | None, scan_finished: datetime | None,
                  scan_status: str, providers: list[str], data_classification: str | None = None) -> dict[str, Any]:
    b = _Builder()
    asset_components = [_asset_component(b, a) for a in assets]
    asset_refs = {c["bom-ref"] for c in asset_components}
    components = list(b.components.values()) + asset_components
    try:
        serial = f"urn:uuid:{uuid.UUID(scan_id)}"
    except ValueError:
        serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, scan_id)}"
    metadata: dict[str, Any] = {
        "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": __version__,
                                  "supplier": {"name": TOOL_VENDOR}}]},
        "component": {"type": "application", "bom-ref": f"scan/{scan_id}", "name": f"CBOM scan {scan_id}"},
        "properties": [p for p in (_prop("scan_id", scan_id), _prop("scan_status", scan_status),
                                   _prop("scan_started", _iso(scan_started)), _prop("scan_finished", _iso(scan_finished)),
                                   _prop("providers", ",".join(sorted(providers))),
                                   _prop("organization", tenant_name)) if p],
    }
    if data_classification:                  # sample scans only: SYNTHETIC / DEMO DATA, never customer data
        metadata["component"]["name"] = f"SYNTHETIC / DEMO DATA - CBOM sample scan {scan_id}"
        metadata["component"]["description"] = ("Generated from bundled synthetic fixtures; not customer cloud data.")
        metadata["properties"] += [p for p in (_prop("data_classification", data_classification),
                                               _prop("data_label", "SYNTHETIC / DEMO DATA")) if p]
    ts = _iso(scan_finished or scan_started)
    if ts:
        metadata["timestamp"] = ts   # real scan time only; never invented
    deps = [{"ref": r, "dependsOn": sorted(on)} for r, on in sorted(b.deps.items())]
    all_refs = {c["bom-ref"] for c in components}
    deps = [d for d in deps if d["ref"] in all_refs]
    for d in deps:
        d["dependsOn"] = [x for x in d["dependsOn"] if x in all_refs]
    doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": serial, "version": 1,
        "metadata": metadata, "components": components,
    }
    if deps:
        doc["dependencies"] = deps
    vulns = [_vulnerability(f, asset_refs) for f in findings]
    if vulns:
        doc["vulnerabilities"] = vulns
    return doc
