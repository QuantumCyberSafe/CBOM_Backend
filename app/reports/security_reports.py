"""Enterprise security reports derived from one scan's engine outputs (customer-view data only).

* crypto inventory (JSON + CSV)    * PQC readiness report        * cloud vulnerability report
* threat detection report          * combined enterprise security report (JSON + standalone HTML)

Every item carries evidence, affected resource, severity, timestamps, remediation and the source provider.
No secrets or key material are present in any input, and none are added here.
"""
from __future__ import annotations

import csv
import io
import json
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from jinja2 import Environment, select_autoescape

SCHEMA = "qsafe-security-report/1.0"
SEV_ORDER = ["critical", "high", "medium", "low", "informational", "unknown"]
CONFIDENTIALITY = {"key_exchange", "transport_security", "encryption", "key_wrapping", "data_at_rest_encryption"}
SIGNING = {"signature", "authentication"}


def _dumps(obj: Any) -> bytes:
    return json.dumps(obj, indent=2, default=lambda v: v.isoformat() if isinstance(v, datetime) else str(v)
                      ).encode("utf-8")


def _header(kind: str, scan: dict[str, Any], generated_at: datetime, organization: str | None) -> dict[str, Any]:
    h = {"schema_version": SCHEMA, "report": kind, "generated_at": generated_at, "organization": organization,
         "scan": {k: scan.get(k) for k in ("id", "name", "status", "started_at", "finished_at")}}
    if scan.get("data_classification"):          # sample scans: SYNTHETIC / DEMO DATA
        h["scan"].update(data_classification=scan["data_classification"], data_label="SYNTHETIC / DEMO DATA")
    return h


def _sev_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    c = Counter(str(i.get("severity")) for i in items)
    return {s: c.get(s, 0) for s in SEV_ORDER}


def _resource(loc: dict[str, Any] | None) -> str | None:
    loc = loc or {}
    for k in ("resource", "endpoint", "vault", "key_ring", "file_path", "kubernetes_resource", "host",
              "resource_name", "account_parameter", "database"):
        if loc.get(k):
            return str(loc[k])
    return None


# ------------------------------------------------------------------------------ crypto inventory --
def _days_left(not_after: Any, now: datetime) -> int | None:
    if not not_after:
        return None
    try:
        dt = not_after if isinstance(not_after, datetime) else datetime.fromisoformat(str(not_after))
        return (dt - now).days
    except (TypeError, ValueError):
        return None


def crypto_inventory(assets: list[dict[str, Any]], scan, generated_at, organization) -> dict[str, Any]:
    now = scan.get("started_at") or generated_at
    keys, certs, protocols, encryption = [], [], [], []
    for a in assets:
        base = {"asset_id": a.get("asset_id"), "name": a.get("asset_name"), "provider": a.get("provider"),
                "resource": _resource(a.get("location")), "location": a.get("location"),
                "evidence_status": a.get("evidence_status"), "evidence_source": a.get("evidence_source"),
                "collected_at": a.get("collection_time")}
        t = a.get("asset_type")
        if t == "key":
            km, rp = a.get("key_metadata") or {}, a.get("rotation_policy") or {}
            keys.append({**base, "algorithm": a.get("algorithm"), "key_size": a.get("key_size"),
                         "curve": a.get("curve"), "purpose": a.get("cryptographic_purpose"),
                         "key_type": km.get("key_type"), "key_state": km.get("key_state"),
                         "key_manager": km.get("key_manager"), "protection_level": km.get("protection_level"),
                         "created": km.get("created"), "expires": km.get("expires"),
                         "rotation": rp.get("status"), "rotation_interval_days": rp.get("rotation_interval_days"),
                         "quantum_classification": a.get("quantum_classification"),
                         "classical_status": a.get("classical_status")})
        elif t == "certificate":
            cm = a.get("certificate_metadata") or {}
            certs.append({**base, "subject": cm.get("subject"), "issuer": cm.get("issuer"),
                          "serial_number": cm.get("serial_number"), "not_before": cm.get("not_before"),
                          "not_after": cm.get("not_after"), "days_to_expiry": _days_left(cm.get("not_after"), now),
                          "public_key": a.get("algorithm"), "signature_algorithm": cm.get("signature_algorithm"),
                          "chain_position": cm.get("chain_position"), "self_signed": cm.get("self_signed"),
                          "issuer_type": cm.get("issuer_type"),
                          "quantum_classification": a.get("quantum_classification")})
        elif t == "protocol":
            p = a.get("protocol") or {}
            protocols.append({**base, "protocol": p.get("name"), "versions_accepted": p.get("versions_accepted"),
                              "minimum_version": p.get("minimum_version"), "cipher_suites": p.get("cipher_suites"),
                              "key_exchange": p.get("key_exchange"), "policy_name": p.get("policy_name"),
                              "exposure": a.get("exposure")})
        elif t == "encryption_configuration":
            e = a.get("encryption_configuration") or {}
            encryption.append({**base, "enabled": e.get("enabled"), "scope": e.get("scope"),
                               "key_management": e.get("key_management"), "https_only": e.get("https_only"),
                               "minimum_tls_version": e.get("minimum_tls_version"), "algorithm": a.get("algorithm")})
    return {
        **_header("crypto_inventory", scan, generated_at, organization),
        "totals": {"assets": len(assets), "keys": len(keys), "certificates": len(certs),
                   "protocol_configurations": len(protocols), "encryption_configurations": len(encryption),
                   "by_type": dict(sorted(Counter(a.get("asset_type") for a in assets).items())),
                   "by_provider": dict(sorted(Counter(a.get("provider") for a in assets).items())),
                   "by_algorithm_family": dict(sorted(Counter(a.get("algorithm_family") or "unknown"
                                                              for a in assets).items())),
                   "by_quantum_classification": dict(sorted(Counter(a.get("quantum_classification")
                                                                    for a in assets).items())),
                   "customer_managed_keys": sum(1 for k in keys if k["key_manager"] == "customer"),
                   "keys_without_rotation": sum(1 for k in keys if k["rotation"] in ("disabled", "not_configured")),
                   "certificates_expired": sum(1 for c in certs if c["days_to_expiry"] is not None
                                               and c["days_to_expiry"] < 0)},
        "keys": keys, "certificates": certs, "protocols": protocols, "encryption": encryption,
        "note": "Metadata only. Private key material and secret values are never retrieved.",
    }


def crypto_inventory_csv(assets: list[dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    cols = ["asset_id", "asset_type", "asset_name", "provider", "resource", "algorithm", "algorithm_family",
            "key_size", "curve", "cryptographic_purpose", "quantum_classification", "classical_status",
            "validity_end", "exposure", "evidence_status", "collection_time"]
    w = csv.writer(buf)
    w.writerow(cols)
    for a in sorted(assets, key=lambda x: (x.get("provider") or "", x.get("asset_type") or "", x.get("asset_id") or "")):
        row = {**a, "resource": _resource(a.get("location"))}
        w.writerow(["" if row.get(c) is None else _csv_safe(str(row.get(c))) for c in cols])
    return buf.getvalue().encode("utf-8")


def _csv_safe(v: str) -> str:
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v    # spreadsheet formula injection guard


# --------------------------------------------------------------------------------- PQC readiness --
def _pq_priority(a: dict[str, Any]) -> tuple[int, str, str]:
    purpose = a.get("cryptographic_purpose") or "unknown"
    internet = a.get("exposure") == "internet"
    if purpose in CONFIDENTIALITY:
        return ((1 if internet else 2), "Harvest-now-decrypt-later exposure of confidential data",
                "Adopt hybrid key establishment (e.g. X25519MLKEM768 / ML-KEM, FIPS 203) where supported.")
    if purpose in SIGNING:
        return (3, "Signature forgery once a cryptographically relevant quantum computer exists",
                "Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); prioritise long-lived roots and "
                "code-signing keys.")
    return (4, "Quantum-vulnerable public-key algorithm of undetermined purpose",
            "Confirm the key's purpose, then plan ML-KEM or ML-DSA migration accordingly.")


def pqc_readiness(pq: dict[str, Any], assets, findings, scan, generated_at, organization) -> dict[str, Any]:
    qv = [a for a in assets if a.get("quantum_classification") == "quantum_vulnerable"]
    items = []
    for a in qv:
        prio, why, rec = _pq_priority(a)
        items.append({"asset_id": a.get("asset_id"), "name": a.get("asset_name"), "asset_type": a.get("asset_type"),
                      "provider": a.get("provider"), "resource": _resource(a.get("location")),
                      "algorithm": a.get("algorithm"), "key_size": a.get("key_size"), "curve": a.get("curve"),
                      "purpose": a.get("cryptographic_purpose"), "exposure": a.get("exposure"),
                      "migration_priority": prio, "rationale": why, "recommendation": rec,
                      "evidence_status": a.get("evidence_status"), "collected_at": a.get("collection_time")})
    items.sort(key=lambda x: (x["migration_priority"], x["provider"] or "", x["asset_id"] or ""))
    pq_findings = [f for f in findings if f.get("category") == "Post-Quantum Readiness"]
    return {
        **_header("pqc_readiness", scan, generated_at, organization),
        "readiness": pq.get("overall"), "discovery_coverage": pq.get("discovery_coverage"),
        "asset_totals": pq.get("assets"), "by_provider": pq.get("by_provider"), "by_layer": pq.get("by_layer"),
        "top_quantum_vulnerable_algorithms": pq.get("top_quantum_vulnerable_algorithms"),
        "post_quantum_algorithms": pq.get("post_quantum_algorithms"),
        "migration_inventory": items,
        "migration_priority_definition": {
            "1": "Confidentiality (key exchange / transport / encryption / key wrapping), internet-exposed",
            "2": "Confidentiality, other exposure", "3": "Signatures and authentication",
            "4": "Purpose undetermined"},
        "pq_findings": len(pq_findings),
        "note": "Quantum-vulnerable means breakable by a future cryptographically relevant quantum computer. It "
                "does not mean the asset is compromised today.",
        "formula_version": pq.get("formula_version"),
    }


# ---------------------------------------------------------------------------- cloud vulnerability --
def _finding_item(f: dict[str, Any]) -> dict[str, Any]:
    ev = f.get("evidence") or {}
    aa = f.get("affected_asset") or {}
    return {"finding_id": f.get("finding_id"), "title": f.get("finding_name"), "category": f.get("category"),
            "severity": f.get("severity"), "status": f.get("status"), "source_provider": f.get("provider"),
            "layer": f.get("affected_layer"), "affected_resource": _resource(f.get("location")) or aa.get("asset_name"),
            "affected_asset": aa, "description": f.get("description"),
            "evidence": {"observed": ev.get("observed_value"), "expected": ev.get("expected_value"),
                         "source": ev.get("source"), "confidence": ev.get("confidence"),
                         "collection_status": ev.get("collection_status"), "evidence_id": ev.get("evidence_id")},
            "observed_at": ev.get("collection_time"), "impact": f.get("security_impact"),
            "remediation": f.get("recommendation"), "attack": f.get("attack_name"), "cwe": f.get("cwe") or [],
            "references": f.get("references") or []}


def cloud_vulnerability(findings, provider_runs, scan, generated_at, organization) -> dict[str, Any]:
    items = [_finding_item(f) for f in findings]
    by_provider: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for i in items:
        by_provider[i["source_provider"] or "unknown"].append(i)
    actionable = [i for i in items if i["status"] in ("confirmed_weakness", "potential_risk")]
    return {
        **_header("cloud_vulnerability", scan, generated_at, organization),
        "totals": {"findings": len(items), "actionable": len(actionable), "by_severity": _sev_counts(items),
                   "by_status": dict(sorted(Counter(i["status"] for i in items).items())),
                   "by_category": dict(sorted(Counter(i["category"] for i in items).items()))},
        "providers": {p: {"findings": len(v), "by_severity": _sev_counts(v),
                          "items": sorted(v, key=lambda x: (SEV_ORDER.index(x["severity"])
                                                            if x["severity"] in SEV_ORDER else 9, x["finding_id"]))}
                      for p, v in sorted(by_provider.items())},
        "coverage": [{"provider": r.get("provider"), "label": r.get("label"), "status": r.get("status"),
                      "resources_inspected": r.get("resources_inspected"),
                      "resources_inaccessible": r.get("resources_inaccessible"), "limitations": r.get("limitations")}
                     for r in provider_runs],
        "note": "Status 'confirmed_weakness' is based on observed configuration; 'potential_risk' on declared or "
                "documented configuration. Resources that could not be inspected are reported, not assumed secure.",
    }


# ------------------------------------------------------------------------------- threat detection --
def threat_detection(threat_summary, detections, telemetry, scan, generated_at, organization) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in detections:
        grouped[d["classification"]].append(d)
    return {
        **_header("threat_detection", scan, generated_at, organization),
        "assessment": threat_summary,
        "confirmed_alerts": grouped.get("confirmed_alert", []),
        "suspicious_indicators": grouped.get("suspicious_indicator", []),
        "configuration_weaknesses": grouped.get("configuration_weakness", []),
        "telemetry_gaps": grouped.get("telemetry_gap", []),
        "telemetry_coverage": telemetry,
        "classification_definitions": {
            "confirmed_alert": "Raised by a provider-native detection service or correlated with one; requires "
                               "triage, not proof of compromise.",
            "suspicious_indicator": "Audit / sign-in activity matching a documented detection rule.",
            "configuration_weakness": "Security posture weakness; not evidence of an attack.",
            "telemetry_gap": "A telemetry source could not be read. Missing telemetry is not evidence that no "
                             "attack occurred."},
    }


# ------------------------------------------------------------------------------------- enterprise --
def enterprise(*, scan, generated_at, organization, risk, inventory, pqc, vuln, threat) -> dict[str, Any]:
    return {
        **_header("enterprise_security", scan, generated_at, organization),
        "risk_dimensions": risk,
        "inventory_totals": inventory["totals"],
        "pqc_readiness": {"readiness": pqc["readiness"], "migration_items": len(pqc["migration_inventory"]),
                          "priority_counts": dict(sorted(Counter(str(i["migration_priority"])
                                                                 for i in pqc["migration_inventory"]).items()))},
        "vulnerabilities": vuln["totals"],
        "threat_detection": threat["assessment"],
        "top_vulnerabilities": [i for p in vuln["providers"].values() for i in p["items"]
                                if i["status"] in ("confirmed_weakness", "potential_risk")
                                and i["severity"] in ("critical", "high", "medium")][:25],
        "top_detections": [d for d in (threat["confirmed_alerts"] + threat["suspicious_indicators"])][:25],
        "pqc_priorities": [i for i in pqc["migration_inventory"] if i["migration_priority"] <= 2][:25],
    }


_HTML = Environment(autoescape=select_autoescape(default=True, default_for_string=True)).from_string("""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>QuantumCyberSafe Enterprise Security Report</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:2rem;color:#1b1f24}h1{font-size:1.5rem}
h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #d0d7de;padding-bottom:.3rem}
table{border-collapse:collapse;width:100%;font-size:.85rem;margin:.5rem 0}th,td{border:1px solid #d0d7de;
padding:.35rem .5rem;text-align:left;vertical-align:top}th{background:#f6f8fa}.muted{color:#57606a}
.tag{display:inline-block;padding:0 .4rem;border-radius:.3rem;background:#eef1f4;font-size:.8rem}</style></head>
<body>{% if r.scan.data_classification %}<p role="alert" style="background:#b45309;color:#fff;font-weight:700;
padding:.6rem 1rem;border-radius:.4rem">SYNTHETIC / DEMO DATA &mdash; generated from bundled sample fixtures, not from
a customer cloud account.</p>{% endif %}<h1>QuantumCyberSafe Enterprise Security Report</h1>
<p class="muted">{{ organization or "" }} · scan {{ r.scan.name or r.scan.id }} ({{ r.scan.status }}) ·
generated {{ r.generated_at }}</p>
<h2>Risk dimensions</h2><p class="muted">Each dimension is scored separately (0-100); no composite score is
computed.</p><table><tr><th>Dimension</th><th>Score</th><th>Level</th><th>Basis</th></tr>
{% for name, d in r.risk_dimensions.dimensions.items() %}<tr><td>{{ name.replace("_", " ") }}</td>
<td>{{ "n/a" if d.score is none else d.score }}</td><td>{{ d.level }}</td><td>{{ d.basis }}</td></tr>{% endfor %}
</table>
<h2>Threat detection</h2><p><span class="tag">{{ r.threat_detection.attack_assessment }}</span>
{{ r.threat_detection.statement }}</p>
<table><tr><th>Classification</th><th>Count</th></tr>{% for k, v in r.threat_detection.by_classification.items() %}
<tr><td>{{ k }}</td><td>{{ v }}</td></tr>{% endfor %}</table>
{% if r.top_detections %}<table><tr><th>Detection</th><th>Class</th><th>Severity</th><th>Source</th>
<th>When</th><th>Explanation</th><th>Recommendation</th></tr>{% for d in r.top_detections %}<tr>
<td>{{ d.title }}<br><span class="muted">{{ d.detection_id }}</span></td><td>{{ d.classification }}</td>
<td>{{ d.severity }}</td><td>{{ d.provider }} · {{ d.sources|join(", ") }}</td>
<td>{{ d.first_seen }} – {{ d.last_seen }}</td><td>{{ d.explanation|join(" ") }}</td><td>{{ d.recommendation }}</td>
</tr>{% endfor %}</table>{% endif %}
<h2>Cloud vulnerabilities</h2><table><tr>{% for s, n in r.vulnerabilities.by_severity.items() %}<th>{{ s }}</th>
{% endfor %}</tr><tr>{% for s, n in r.vulnerabilities.by_severity.items() %}<td>{{ n }}</td>{% endfor %}</tr></table>
{% if r.top_vulnerabilities %}<table><tr><th>Finding</th><th>Severity</th><th>Status</th><th>Provider</th>
<th>Resource</th><th>Evidence</th><th>Remediation</th></tr>{% for f in r.top_vulnerabilities %}<tr>
<td>{{ f.title }}<br><span class="muted">{{ f.finding_id }}</span></td><td>{{ f.severity }}</td><td>{{ f.status }}</td>
<td>{{ f.source_provider }}</td><td>{{ f.affected_resource }}</td><td>{{ f.evidence.observed }}</td>
<td>{{ f.remediation }}</td></tr>{% endfor %}</table>{% endif %}
<h2>Post-quantum readiness</h2><p>Status: {{ r.pqc_readiness.readiness.label if r.pqc_readiness.readiness else "n/a" }}
· migration items: {{ r.pqc_readiness.migration_items }}</p><p class="muted">Quantum-vulnerable does not mean
compromised.</p>{% if r.pqc_priorities %}<table><tr><th>Asset</th><th>Algorithm</th><th>Purpose</th><th>Priority</th>
<th>Recommendation</th></tr>{% for i in r.pqc_priorities %}<tr><td>{{ i.name }}<br><span class="muted">
{{ i.provider }} · {{ i.resource }}</span></td><td>{{ i.algorithm }}</td><td>{{ i.purpose }}</td>
<td>{{ i.migration_priority }}</td><td>{{ i.recommendation }}</td></tr>{% endfor %}</table>{% endif %}
<h2>Cryptographic inventory</h2><table>{% for k, v in r.inventory_totals.items() if v is not mapping %}<tr>
<th>{{ k.replace("_", " ") }}</th><td>{{ v }}</td></tr>{% endfor %}</table>
</body></html>""")


def enterprise_html(report: dict[str, Any], organization: str | None) -> bytes:
    data = json.loads(_dumps(report))
    return _HTML.render(r=data, organization=organization).encode("utf-8")


def build_security_reports(*, scan, generated_at, organization, assets, findings, pq, provider_runs, risk,
                           threat_summary, detections, telemetry) -> dict[str, tuple[str, str, bytes]]:
    inv = crypto_inventory(assets, scan, generated_at, organization)
    pqc = pqc_readiness(pq, assets, findings, scan, generated_at, organization)
    vuln = cloud_vulnerability(findings, provider_runs, scan, generated_at, organization)
    thr = threat_detection(threat_summary, detections, telemetry, scan, generated_at, organization)
    ent = enterprise(scan=scan, generated_at=generated_at, organization=organization, risk=risk, inventory=inv,
                     pqc=pqc, vuln=vuln, threat=thr)
    return {
        "crypto_inventory": ("crypto-inventory.json", "application/json", _dumps(inv)),
        "crypto_inventory_csv": ("crypto-inventory.csv", "text/csv; charset=utf-8", crypto_inventory_csv(assets)),
        "pqc_readiness": ("pqc-readiness-report.json", "application/json", _dumps(pqc)),
        "cloud_vulnerability": ("cloud-vulnerability-report.json", "application/json", _dumps(vuln)),
        "threat_detection": ("threat-detection-report.json", "application/json", _dumps(thr)),
        "enterprise_json": ("enterprise-security-report.json", "application/json", _dumps(ent)),
        "enterprise_html": ("enterprise-security-report.html", "text/html; charset=utf-8",
                            enterprise_html(ent, organization)),
    }


SECURITY_REPORT_TYPES = ("crypto_inventory", "crypto_inventory_csv", "pqc_readiness", "cloud_vulnerability",
                         "threat_detection", "enterprise_json", "enterprise_html")
