"""NIST compliance alignment from scan evidence (D-9). Not a certification.

Each control maps to existing finding rules and to an in-scope asset predicate. Per control, against one scan
(default: latest full scan):

* ``fail``                  – findings of the control's rules exist (evidence: finding ids)
* ``pass``                  – in-scope assets were observed and none produced a finding (evidence: asset ids), and
                              the scan's classification coverage is sufficient (PQ-readiness status ``assessed``)
* ``insufficient_evidence`` – no scan, or coverage is insufficient, so absence of findings proves nothing
* ``not_applicable``        – no in-scope assets were observed in this scan

``coverage_pct`` = in-scope assets without a finding of the control / in-scope assets. ``score`` = passed controls /
(passed + failed) — null when nothing is assessable. No control is ever marked compliant without evidence.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engine.algorithms import identify
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from app.services import dashboard_service as dash

CATALOGUE_VERSION = "nist-controls/1.0"
DISCLAIMER = ("Alignment assessment derived from read-only scan evidence. It is not a certification or audit opinion "
              "and covers only the cryptographic assets the scan could observe.")


@lru_cache(maxsize=4096)
def _primitive(alg: str) -> str:
    return identify(alg).primitive


def _fam(*fams: str) -> Callable[[CryptoAsset], bool]:
    return lambda a: (a.algorithm_family or "").upper() in fams


def _symmetric(a: CryptoAsset) -> bool:
    return bool(a.algorithm) and _primitive(a.algorithm) in ("block-cipher", "stream-cipher", "ae")


def _hashing(a: CryptoAsset) -> bool:
    return a.asset_type == "certificate" or bool(a.hash_algorithm) or (
        bool(a.algorithm) and _primitive(a.algorithm) in ("hash", "mac"))


def _tls(a: CryptoAsset) -> bool:
    return a.asset_type == "protocol" and (a.protocol or {}).get("name") == "tls"


@dataclass(frozen=True)
class Control:
    id: str
    framework: str
    reference: str
    control: str
    rule_ids: tuple[str, ...]
    in_scope: Callable[[CryptoAsset], bool]


CONTROLS: tuple[Control, ...] = (
    Control("NIST-131A-RSA", "NIST SP 800-131A Rev. 2", "§2 / Table 1",
            "RSA keys provide at least 112-bit security (modulus >= 2048 bits)", ("QS-CRYPTO-001",), _fam("RSA")),
    Control("NIST-131A-DH", "NIST SP 800-131A Rev. 2", "§3", "Finite-field Diffie-Hellman groups of at least 2048 bits",
            ("QS-CRYPTO-002",), _fam("DH")),
    Control("NIST-131A-EC", "NIST SP 800-131A Rev. 2", "§2 / §3", "Elliptic curves provide at least 112-bit security",
            ("QS-CRYPTO-003",), _fam("EC")),
    Control("NIST-131A-DSA", "NIST SP 800-131A Rev. 2", "§2", "DSA is not used to generate new signatures",
            ("QS-CRYPTO-004",), _fam("DSA")),
    Control("NIST-131A-SYM", "NIST SP 800-131A Rev. 2", "§1 / §2",
            "Only approved symmetric ciphers and modes (no DES/3DES/RC4, no ECB)", ("QS-CRYPTO-005", "QS-CRYPTO-006"),
            _symmetric),
    Control("NIST-131A-HASH", "NIST SP 800-131A Rev. 2", "§9",
            "SHA-1 and weaker hashes are not used for digital signatures or integrity",
            ("QS-CRYPTO-007", "QS-CRYPTO-008", "QS-CERT-003"), _hashing),
    Control("NIST-52-VERSION", "NIST SP 800-52 Rev. 2", "§3.1", "TLS servers support only TLS 1.2 or later",
            ("QS-TLS-001",), _tls),
    Control("NIST-52-CIPHERS", "NIST SP 800-52 Rev. 2", "§3.3",
            "TLS servers offer only recommended cipher suites with forward secrecy", ("QS-TLS-002", "QS-TLS-003"),
            _tls),
    Control("NIST-52-CERT", "NIST SP 800-52 Rev. 2", "§3.2 / §4.5",
            "Server certificates are valid, trusted and verified by clients",
            ("QS-CERT-001", "QS-CERT-004", "QS-TLS-004"), lambda a: a.asset_type == "certificate" or _tls(a)),
    Control("NIST-57-CRYPTOPERIOD", "NIST SP 800-57 Part 1 Rev. 5", "§5.3",
            "Keys are rotated within defined cryptoperiods", ("QS-KEY-003",), lambda a: a.asset_type == "key"),
    Control("NIST-57-PROTECTION", "NIST SP 800-57 Part 1 Rev. 5", "§6",
            "Keys are protected (no hard-coded or unprotected private keys; deletion safeguards)",
            ("QS-KEY-001", "QS-KEY-002", "QS-KEY-004"),
            lambda a: a.asset_type in ("key", "keystore", "key_management_service")),
    Control("NIST-63B-PASSWORD", "NIST SP 800-63B", "§5.1.1.2",
            "Memorized secrets are stored with a suitable salted key-derivation function", ("QS-CRYPTO-010",),
            lambda a: a.cryptographic_purpose == "password_hashing"),
    Control("NIST-PQC-INVENTORY", "NIST FIPS 203 / 204 / 205, NIST IR 8547", "Transition",
            "Quantum-vulnerable public-key cryptography is inventoried and replaced with ML-KEM / ML-DSA / SLH-DSA",
            ("QS-PQ-001",), lambda a: a.quantum_classification not in ("not_assessed", "unknown")),
)


def nist(db: Session, tenant_id: str, scan_id: str | None) -> dict[str, Any]:
    scan = dash.resolve_scan(db, tenant_id, scan_id)
    full = scan is not None and dash._is_full(scan)
    readiness = ((scan.summary or {}).get("pq_readiness") or {}) if full else {}
    sufficient = readiness.get("status") == "assessed"
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    if full:
        assets = list(db.scalars(select(CryptoAsset).where(CryptoAsset.scan_id == scan.id,
                                                           CryptoAsset.tenant_id == tenant_id)
                                 .order_by(CryptoAsset.asset_id)))
        findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id, Finding.tenant_id == tenant_id)
                                   .order_by(Finding.finding_id)))
    controls = []
    for c in CONTROLS:
        scoped = [a for a in assets if c.in_scope(a)]
        hits = [f for f in findings if f.rule_id in c.rule_ids]
        failing_assets = {f.asset_id for f in hits if f.asset_id}
        if not full:
            status, reason = "insufficient_evidence", "No completed scan is available."
        elif hits:
            status, reason = "fail", f"{len(hits)} finding(s) of rules {', '.join(c.rule_ids)}."
        elif not scoped:
            status, reason = "not_applicable", "No in-scope assets were observed in this scan."
        elif not sufficient:
            status, reason = "insufficient_evidence", ("Classification coverage is insufficient "
                                                       f"(PQ-readiness status: {readiness.get('status')}).")
        else:
            status, reason = "pass", f"{len(scoped)} in-scope asset(s) assessed without findings."
        ok = [a for a in scoped if a.asset_id not in failing_assets]
        controls.append({
            "id": c.id, "framework": c.framework, "reference": c.reference, "control": c.control,
            "rule_ids": list(c.rule_ids), "status": status, "reason": reason,
            "in_scope_assets": len(scoped), "assets_with_findings": len(failing_assets & {a.asset_id for a in scoped}),
            "coverage_pct": round(100.0 * len(ok) / len(scoped), 1) if scoped and full else None,
            "evidence": {"finding_ids": [f.finding_id for f in hits][:50],
                         "asset_ids": [a.asset_id for a in (ok if status == "pass" else scoped)][:50]}})
    counts = {s: sum(1 for x in controls if x["status"] == s)
              for s in ("pass", "fail", "insufficient_evidence", "not_applicable")}
    assessable = counts["pass"] + counts["fail"]
    return {"catalogue_version": CATALOGUE_VERSION, "disclaimer": DISCLAIMER, "scan": dash.scan_block(scan),
            "summary": {"controls": len(controls), **counts, "assessable": assessable,
                        "score": round(100.0 * counts["pass"] / assessable, 1) if assessable else None,
                        "classification_status": readiness.get("status")},
            "frameworks": sorted({c.framework for c in CONTROLS}), "controls": controls}
