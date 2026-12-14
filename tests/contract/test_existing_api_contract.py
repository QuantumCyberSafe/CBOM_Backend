"""M0 - before-change contract baseline for every existing HTTP operation.

Four snapshots (``tests/contract/snapshots``):

* ``api_responses.json``   - status, headers and normalised body of every operation (success and error paths)
                             after a full offline fixture scan with a pinned engine clock.
* ``auth_matrix.json``     - authentication / role / tenant-isolation outcome of every operation.
* ``openapi_schema.json``  - request/response schemas of the existing API (paths + components).
* ``engine_behaviour.json``- algorithm classification and cipher-suite parsing for representative inputs.

All comparisons are backward-compatibility checks: recorded values must stay identical, additive keys are
permitted. Re-baseline (only for an approved, intentional change) with:
    QSAFE_UPDATE_CONTRACT_SNAPSHOTS=1 pytest tests/contract
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import fixture_provider_payload, register
from tests.contract.harness import PINNED_NOW, _canonical, compare, normalize, record

SNAP_DIR = Path(__file__).parent / "snapshots"
UPDATE = os.environ.get("QSAFE_UPDATE_CONTRACT_SNAPSHOTS") == "1"
API = "/api/v1"
PASSWORD = "Sup3r-Secret-Passw0rd!"

# Every existing operation (32 under /api/v1 + 3 unversioned). Used to prove the baseline is complete.
EXISTING_OPERATIONS = [
    ("GET", "/health"), ("GET", "/api/v1/openapi.json"), ("GET", "/docs"),
    ("POST", "/api/v1/auth/register"), ("POST", "/api/v1/auth/login"), ("GET", "/api/v1/auth/me"),
    ("GET", "/api/v1/users"), ("POST", "/api/v1/users"), ("DELETE", "/api/v1/users/{user_id}"),
    ("GET", "/api/v1/license"), ("POST", "/api/v1/license/activate"),
    ("POST", "/api/v1/scans/configurations"), ("GET", "/api/v1/scans/configurations"),
    ("GET", "/api/v1/scans/configurations/{configuration_id}"),
    ("PUT", "/api/v1/scans/configurations/{configuration_id}"),
    ("DELETE", "/api/v1/scans/configurations/{configuration_id}"),
    ("POST", "/api/v1/scans/validate-credentials"),
    ("POST", "/api/v1/scans"), ("GET", "/api/v1/scans"), ("GET", "/api/v1/scans/{scan_id}"),
    ("DELETE", "/api/v1/scans/{scan_id}"), ("GET", "/api/v1/scans/{scan_id}/status"),
    ("POST", "/api/v1/scans/{scan_id}/cancel"),
    ("GET", "/api/v1/scans/{scan_id}/assets"), ("GET", "/api/v1/scans/{scan_id}/assets/{asset_id}"),
    ("GET", "/api/v1/scans/{scan_id}/findings"), ("GET", "/api/v1/scans/{scan_id}/findings/{finding_id}"),
    ("GET", "/api/v1/scans/{scan_id}/recommendations"),
    ("POST", "/api/v1/scans/{scan_id}/recommendations/generate"),
    ("GET", "/api/v1/scans/{scan_id}/cbom"), ("GET", "/api/v1/scans/{scan_id}/reports/summary"),
    ("GET", "/api/v1/scans/{scan_id}/reports/findings.csv"),
    ("GET", "/api/v1/scans/{scan_id}/reports/findings.json"),
    ("GET", "/api/v1/scans/{scan_id}/reports/html"), ("GET", "/api/v1/scans/{scan_id}/pq-readiness"),
]


# ------------------------------------------------------------------ helpers --
def _check(name: str, current: Any) -> list[str]:
    """Compare with (or write) a snapshot. Returns additive extras for information."""
    path = SNAP_DIR / f"{name}.json"
    if UPDATE or not path.exists():
        SNAP_DIR.mkdir(exist_ok=True)
        path.write_text(json.dumps(current, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    expected = json.loads(path.read_text(encoding="utf-8"))
    breaking, extras = compare(expected, json.loads(json.dumps(current)))
    if os.environ.get("QSAFE_CONTRACT_DIFF_DIR"):   # full diff for review (breaking + additive)
        out = Path(os.environ["QSAFE_CONTRACT_DIFF_DIR"]) / f"{name}.diff.txt"
        out.write_text("BREAKING\n" + "\n".join(breaking) + "\n\nADDITIVE\n" + "\n".join(extras) + "\n",
                       encoding="utf-8")
    assert not breaking, f"{name}: {len(breaking)} backward-incompatible change(s):\n" + "\n".join(breaking[:40])
    return extras


@pytest.fixture()
def pinned_clock(monkeypatch):
    import app.services.scan_runner as runner
    monkeypatch.setattr(runner, "_now", lambda: PINNED_NOW)


class Recorder:
    def __init__(self, client):
        self.c = client
        self.steps: dict[str, Any] = {}
        self.covered: set[tuple[str, str]] = set()

    def call(self, step: str, method: str, template: str, path: str | None = None, *, digest_only: bool = False,
             **kw):
        resp = self.c.request(method, path or template, **kw)
        assert step not in self.steps, step
        rec = record(resp)
        if digest_only:   # same body as another recorded step (e.g. ?download=true): keep status/headers + digest
            rec["body"] = {"sha256_canonical": hashlib.sha256(json.dumps(_canonical(rec["body"]), sort_keys=True).encode()).hexdigest()}
        self.steps[step] = {"operation": f"{method} {template}", **rec}
        self.covered.add((method, template))
        return resp


def _ids(r) -> Any:
    return r.json()


# ===================================================== 1. response contract ==
def test_existing_api_responses_match_baseline(client, settings, pinned_clock):
    R = Recorder(client)
    S = f"{API}/scans/{{scan_id}}"

    R.call("health", "GET", "/health")
    R.call("openapi", "GET", "/api/v1/openapi.json")
    R.call("docs", "GET", "/docs")

    # ---- auth ------------------------------------------------------------------
    r = R.call("register.ok", "POST", f"{API}/auth/register",
               json={"organization": "Example Org", "email": "admin@example.com", "password": PASSWORD,
                     "full_name": "Ada Admin"})
    admin = {"Authorization": f"Bearer {r.json()['access_token']}"}
    R.call("register.duplicate", "POST", f"{API}/auth/register",
           json={"organization": "Other", "email": "ADMIN@example.com", "password": PASSWORD})
    R.call("register.short_password", "POST", f"{API}/auth/register",
           json={"organization": "Org", "email": "x@example.com", "password": "short"})
    R.call("register.extra_field", "POST", f"{API}/auth/register",
           json={"organization": "Org", "email": "y@example.com", "password": PASSWORD, "role": "admin"})
    R.call("login.ok", "POST", f"{API}/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    R.call("login.bad_password", "POST", f"{API}/auth/login", json={"email": "admin@example.com", "password": "nope"})
    R.call("login.unknown_user", "POST", f"{API}/auth/login", json={"email": "nobody@example.com", "password": "x"})
    R.call("me", "GET", f"{API}/auth/me", headers=admin)
    R.call("me.bad_token", "GET", f"{API}/auth/me", headers={"Authorization": "Bearer not-a-token"})

    # ---- users / licence ---------------------------------------------------------
    R.call("users.list.initial", "GET", f"{API}/users", headers=admin)
    analyst_user = R.call("users.create.analyst", "POST", f"{API}/users", headers=admin,
                          json={"email": "ana@example.com", "password": PASSWORD, "role": "analyst"}).json()
    R.call("users.create.viewer", "POST", f"{API}/users", headers=admin,
           json={"email": "vic@example.com", "password": PASSWORD, "role": "viewer", "full_name": "Vic"})
    R.call("users.create.duplicate", "POST", f"{API}/users", headers=admin,
           json={"email": "ana@example.com", "password": PASSWORD})
    R.call("users.create.bad_role", "POST", f"{API}/users", headers=admin,
           json={"email": "z@example.com", "password": PASSWORD, "role": "root"})
    R.call("users.list.after", "GET", f"{API}/users", headers=admin)
    R.call("license.get", "GET", f"{API}/license", headers=admin)
    R.call("license.activate.invalid", "POST", f"{API}/license/activate", headers=admin,
           json={"license_key": "qsafe1.not-a-valid-licence-key-at-all"})

    # ---- configurations / credentials -------------------------------------------
    cfg_body = {"name": "baseline", "description": "all fixture providers", "providers": fixture_provider_payload()}
    cfg = R.call("configurations.create", "POST", f"{API}/scans/configurations", headers=admin, json=cfg_body).json()
    C = f"{API}/scans/configurations/{{configuration_id}}"
    R.call("configurations.create.invalid_provider", "POST", f"{API}/scans/configurations", headers=admin,
           json={"name": "bad", "providers": [{"provider": "nope", "auth_method": "x", "settings": {}}]})
    R.call("configurations.create.empty_providers", "POST", f"{API}/scans/configurations", headers=admin,
           json={"name": "bad", "providers": []})
    R.call("configurations.list", "GET", f"{API}/scans/configurations", headers=admin)
    R.call("configurations.get", "GET", C, C.format(configuration_id=cfg["id"]), headers=admin)
    R.call("configurations.get.missing", "GET", C, C.format(configuration_id="00000000-0000-0000-0000-000000000000"),
           headers=admin)
    put = R.call("configurations.put", "PUT", C, C.format(configuration_id=cfg["id"]), headers=admin,
                 json=dict(cfg_body, name="baseline-renamed")).json()
    # Documented current behaviour (G-02): PUT recreates provider rows, so provider-config ids change.
    R.steps["configurations.put.behaviour"] = {
        "provider_config_ids_changed": sorted(p["id"] for p in cfg["providers"]) !=
                                       sorted(p["id"] for p in put["providers"]),
        "provider_count_before": len(cfg["providers"]), "provider_count_after": len(put["providers"])}
    cfg = put
    net = next(p for p in cfg["providers"] if p["provider"] == "network")
    R.call("validate.inline", "POST", f"{API}/scans/validate-credentials", headers=admin,
           json={"provider_config": fixture_provider_payload(["network"])[0]})
    R.call("validate.stored", "POST", f"{API}/scans/validate-credentials", headers=admin,
           json={"configuration_id": cfg["id"], "provider_config_id": net["id"]})
    R.call("validate.missing_args", "POST", f"{API}/scans/validate-credentials", headers=admin, json={})

    # ---- scans ----------------------------------------------------------------------
    scan = R.call("scans.create", "POST", f"{API}/scans", headers=admin,
                  json={"configuration_id": cfg["id"], "name": "baseline-scan"}).json()
    sid = scan["id"]
    R.call("scans.create.both_sources", "POST", f"{API}/scans", headers=admin,
           json={"configuration_id": cfg["id"], "providers": fixture_provider_payload(["network"])})
    R.call("scans.create.no_source", "POST", f"{API}/scans", headers=admin, json={})
    adhoc = R.call("scans.create.adhoc", "POST", f"{API}/scans", headers=admin,
                   json={"providers": fixture_provider_payload(["database"]), "name": "adhoc"}).json()
    R.call("scans.list", "GET", f"{API}/scans", headers=admin)
    R.call("scans.list.status_filter", "GET", f"{API}/scans?status=partial", headers=admin)
    R.call("scans.list.paging", "GET", f"{API}/scans?page=2&page_size=1", headers=admin)
    R.call("scans.list.bad_page_size", "GET", f"{API}/scans?page_size=501", headers=admin)
    R.call("scans.get", "GET", S, S.format(scan_id=sid), headers=admin)
    R.call("scans.get.missing", "GET", S, S.format(scan_id="00000000-0000-0000-0000-000000000000"), headers=admin)
    R.call("scans.status", "GET", f"{S}/status", f"{S}/status".format(scan_id=sid), headers=admin)
    R.call("scans.cancel.finished", "POST", f"{S}/cancel", f"{S}/cancel".format(scan_id=sid), headers=admin)

    # ---- results --------------------------------------------------------------------
    A = f"{S}/assets"
    assets = R.call("assets.list.all", "GET", A, A.format(scan_id=sid) + "?page_size=500", headers=admin).json()
    R.call("assets.list.default_page", "GET", A, A.format(scan_id=sid), headers=admin)
    # The asset sort key (asset_type, asset_name) is not unique (G-09), so which tied assets land on page 1 is
    # not deterministic. Record the envelope and the (deterministic) sort-key sequence for the default page.
    page = R.steps["assets.list.default_page"]["body"]["json"]
    page["items"] = [[i["asset_type"], i["asset_name"]] for i in page["items"]]
    R.steps["assets.list.all.sort_order"] = [[i["asset_type"], i["asset_name"]] for i in assets["items"]]
    R.call("assets.list.type_certificate", "GET", A, A.format(scan_id=sid) + "?asset_type=certificate&page_size=500",
           headers=admin)
    R.call("assets.list.quantum_vulnerable", "GET", A,
           A.format(scan_id=sid) + "?quantum_classification=quantum_vulnerable&page_size=500", headers=admin)
    R.call("assets.list.provider_layer", "GET", A, A.format(scan_id=sid) + "?provider=aws&layer=cloud&page_size=500",
           headers=admin)
    R.call("assets.list.q_rsa", "GET", A, A.format(scan_id=sid) + "?q=rsa&page_size=500", headers=admin)
    R.call("assets.list.algorithm", "GET", A, A.format(scan_id=sid) + "?algorithm=AES-256-GCM&page_size=500",
           headers=admin)
    AD = f"{A}/{{asset_id}}"
    # Fixed subject (asset IDs are deterministic): the baseline asset, independent of list order. Before M1 this
    # was items[0], whose identity among tied (asset_type, asset_name) rows was undefined (G-09).
    get_id = "ast-923037cd06c47d734f55"
    assert get_id in {a["asset_id"] for a in assets["items"]}
    R.call("assets.get", "GET", AD, AD.format(scan_id=sid, asset_id=get_id), headers=admin)
    R.call("assets.get.missing", "GET", AD, AD.format(scan_id=sid, asset_id="CA-doesnotexist"), headers=admin)

    F = f"{S}/findings"
    findings = R.call("findings.list.all", "GET", F, F.format(scan_id=sid) + "?page_size=500", headers=admin).json()
    for variant, qs in (("severity_high", "severity=high"), ("status_potential", "status=potential_risk"),
                        ("layer_network", "layer=network"), ("provider_azure", "provider=azure"),
                        ("category", f"category={findings['items'][0]['category']}"),
                        ("asset", f"asset_id={findings['items'][0]['affected_asset'].get('asset_id') or ''}"),
                        ("q_tls", "q=TLS")):
        R.call(f"findings.list.{variant}", "GET", F, F.format(scan_id=sid) + f"?{qs}&page_size=500", headers=admin)
    FD = f"{F}/{{finding_id}}"
    R.call("findings.get", "GET", FD, FD.format(scan_id=sid, finding_id=findings["items"][0]["finding_id"]),
           headers=admin)
    R.call("findings.get.missing", "GET", FD, FD.format(scan_id=sid, finding_id="CBOM-missing"), headers=admin)

    REC = f"{S}/recommendations"
    R.call("recommendations.list.before", "GET", REC, REC.format(scan_id=sid), headers=admin)
    R.call("recommendations.generate", "POST", f"{REC}/generate", f"{REC}/generate".format(scan_id=sid),
           headers=admin, json={})
    R.call("recommendations.generate.subset", "POST", f"{REC}/generate", f"{REC}/generate".format(scan_id=sid),
           headers=admin, json={"finding_ids": [findings["items"][0]["finding_id"]]})
    R.call("recommendations.list.after", "GET", REC, REC.format(scan_id=sid) + "?page_size=500", headers=admin)
    R.call("recommendations.list.by_finding", "GET", REC,
           REC.format(scan_id=sid) + f"?finding_id={findings['items'][0]['finding_id']}", headers=admin)

    for step, tmpl, qs in (("cbom", f"{S}/cbom", ""), ("cbom.download", f"{S}/cbom", "?download=true"),
                           ("reports.summary", f"{S}/reports/summary", ""),
                           ("reports.summary.download", f"{S}/reports/summary", "?download=true"),
                           ("reports.findings_csv", f"{S}/reports/findings.csv", ""),
                           ("reports.findings_json", f"{S}/reports/findings.json", ""),
                           ("reports.html", f"{S}/reports/html", ""),
                           ("reports.html.download", f"{S}/reports/html", "?download=true"),
                           ("pq_readiness", f"{S}/pq-readiness", "")):
        R.call(step, "GET", tmpl, tmpl.format(scan_id=sid) + qs, headers=admin, digest_only=step.endswith(".download"))

    # ---- queued scan: results unavailable, cancellation, delete-while-running ------------
    import app.workers.dispatcher as d
    original = d.dispatch_scan
    d.dispatch_scan = lambda _sid: None
    try:
        queued = R.call("scans.create.queued", "POST", f"{API}/scans", headers=admin,
                        json={"configuration_id": cfg["id"], "name": "queued"}).json()
    finally:
        d.dispatch_scan = original
    q = queued["id"]
    R.call("pq_readiness.queued", "GET", f"{S}/pq-readiness", f"{S}/pq-readiness".format(scan_id=q), headers=admin)
    R.call("cbom.queued", "GET", f"{S}/cbom", f"{S}/cbom".format(scan_id=q), headers=admin)
    R.call("recommendations.generate.queued", "POST", f"{REC}/generate", f"{REC}/generate".format(scan_id=q),
           headers=admin, json={})
    R.call("scans.delete.running", "DELETE", S, S.format(scan_id=q), headers=admin)
    R.call("scans.cancel.queued", "POST", f"{S}/cancel", f"{S}/cancel".format(scan_id=q), headers=admin)
    from app.services.scan_runner import run_scan
    R.steps["scans.queued.run_after_cancel"] = {"result": run_scan(q)}

    # ---- deletion -------------------------------------------------------------------------
    R.call("scans.delete", "DELETE", S, S.format(scan_id=adhoc["id"]), headers=admin)
    R.call("scans.get.after_delete", "GET", S, S.format(scan_id=adhoc["id"]), headers=admin)
    UD = f"{API}/users/{{user_id}}"
    me = client.get(f"{API}/auth/me", headers=admin).json()
    R.call("users.delete.self", "DELETE", UD, UD.format(user_id=me["id"]), headers=admin)
    R.call("users.delete", "DELETE", UD, UD.format(user_id=analyst_user["id"]), headers=admin)
    R.call("login.deactivated_user", "POST", f"{API}/auth/login", json={"email": "ana@example.com", "password": PASSWORD})
    tmp = client.post(f"{API}/scans/configurations", headers=admin,
                      json={"name": "to-delete", "providers": fixture_provider_payload(["network"])}).json()
    R.call("configurations.delete", "DELETE", C, C.format(configuration_id=tmp["id"]), headers=admin)
    R.call("configurations.get.after_delete", "GET", C, C.format(configuration_id=tmp["id"]), headers=admin)

    missing_ops = set(EXISTING_OPERATIONS) - R.covered
    assert not missing_ops, f"baseline does not cover: {sorted(missing_ops)}"
    _check("api_responses", R.steps)


def test_licence_activation_contract(client, settings, monkeypatch, pinned_clock):
    """The success path of POST /license/activate needs a vendor-signed key (test key pair only)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from scripts.issue_license import build_payload, sign_payload
    key = Ed25519PrivateKey.generate()
    pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    monkeypatch.setattr(settings, "license_public_key_pem", pem)
    monkeypatch.setattr(settings, "license_enforcement", True)
    admin = register(client)
    steps = {"license.get.not_activated": record(client.get(f"{API}/license", headers=admin))}
    lic = sign_payload(key, build_payload("annual", "Example Org", days=365, max_users=10, max_scans=100))
    steps["license.activate.ok"] = record(client.post(f"{API}/license/activate", headers=admin,
                                                      json={"license_key": lic}))
    steps["license.get.active"] = record(client.get(f"{API}/license", headers=admin))
    for s in steps.values():   # expiry/issue dates are relative to now -> volatile
        _strip_dates(s)
    _check("license_contract", steps)


def _strip_dates(obj: Any) -> None:
    if isinstance(obj, dict):
        for k in list(obj):
            if k in ("expires_at", "issued_at", "activated_at", "last_validated_at", "days_remaining"):
                obj[k] = f"<{k}>"
            else:
                _strip_dates(obj[k])
    elif isinstance(obj, list):
        for v in obj:
            _strip_dates(v)


# ========================================================= 2. auth matrix ==
def test_existing_auth_matrix(client, settings, pinned_clock):
    admin = register(client)
    other = register(client, email="other@example.com", org="Other Org")
    for email, role in (("ana@example.com", "analyst"), ("vic@example.com", "viewer")):
        assert client.post(f"{API}/users", headers=admin,
                           json={"email": email, "password": PASSWORD, "role": role}).status_code == 201
    tok = {e: {"Authorization": "Bearer " + client.post(f"{API}/auth/login", json={"email": e, "password": PASSWORD})
               .json()["access_token"]} for e in ("ana@example.com", "vic@example.com")}
    analyst, viewer = tok["ana@example.com"], tok["vic@example.com"]

    cfg = client.post(f"{API}/scans/configurations", headers=admin,
                      json={"name": "m", "providers": fixture_provider_payload(["network", "database"])}).json()
    sid = client.post(f"{API}/scans", headers=admin, json={"configuration_id": cfg["id"]}).json()["id"]
    asset_id = client.get(f"{API}/scans/{sid}/assets", headers=admin).json()["items"][0]["asset_id"]
    finding_id = client.get(f"{API}/scans/{sid}/findings", headers=admin).json()["items"][0]["finding_id"]
    victim = client.post(f"{API}/users", headers=admin,
                         json={"email": "victim@example.com", "password": PASSWORD}).json()["id"]
    throwaway_cfg = client.post(f"{API}/scans/configurations", headers=admin,
                                json={"name": "throwaway", "providers": fixture_provider_payload(["network"])}).json()
    ids = {"scan_id": sid, "configuration_id": cfg["id"], "asset_id": asset_id, "finding_id": finding_id,
           "user_id": victim}
    # destructive probes target throwaway objects so the shared fixtures stay intact for later rows
    ids_for = {("DELETE", "/api/v1/scans/configurations/{configuration_id}"): dict(ids, configuration_id=throwaway_cfg["id"]),
               ("PUT", "/api/v1/scans/configurations/{configuration_id}"): dict(ids, configuration_id=throwaway_cfg["id"])}
    bodies: dict[tuple[str, str], Any] = {
        ("POST", "/api/v1/users"): {"email": "new@example.com", "password": PASSWORD, "role": "viewer"},
        ("POST", "/api/v1/license/activate"): {"license_key": "qsafe1.not-a-valid-licence-key-at-all"},
        ("POST", "/api/v1/scans/configurations"): {"name": "x", "providers": fixture_provider_payload(["network"])},
        ("PUT", "/api/v1/scans/configurations/{configuration_id}"):
            {"name": "x", "providers": fixture_provider_payload(["network"])},
        ("POST", "/api/v1/scans/validate-credentials"): {"provider_config": fixture_provider_payload(["network"])[0]},
        ("POST", "/api/v1/scans"): {"configuration_id": cfg["id"]},
        ("POST", "/api/v1/scans/{scan_id}/recommendations/generate"): {},
    }
    public = {("GET", "/health"), ("GET", "/api/v1/openapi.json"), ("GET", "/docs"),
              ("POST", "/api/v1/auth/register"), ("POST", "/api/v1/auth/login")}

    import app.workers.dispatcher as d
    original = d.dispatch_scan
    d.dispatch_scan = lambda _sid: None          # role probes must not start real scans
    matrix: dict[str, dict[str, int]] = {}
    try:
        for method, tmpl in EXISTING_OPERATIONS:
            if (method, tmpl) in public:
                matrix[f"{method} {tmpl}"] = {"public": True}
                continue
            url = tmpl.format(**ids_for.get((method, tmpl), ids))
            body = bodies.get((method, tmpl))
            kw = {"json": body} if body is not None else {}
            row = {"no_token": client.request(method, url, **kw).status_code,
                   "invalid_token": client.request(method, url, headers={"Authorization": "Bearer x.y.z"},
                                                   **kw).status_code,
                   "viewer": client.request(method, url, headers=viewer, **kw).status_code}
            # analyst / other-tenant probes only for operations that do not destroy the shared fixtures
            if method == "GET" or (method, tmpl) in bodies or tmpl.endswith("/cancel"):
                row["analyst"] = client.request(method, url, headers=analyst, **kw).status_code
            if "{" in tmpl:
                row["other_tenant_admin"] = client.request(method, url, headers=other, **kw).status_code
            if method == "DELETE":
                row["analyst"] = client.request(method, url, headers=analyst).status_code
            matrix[f"{method} {tmpl}"] = row
        # tenant isolation for ids passed in request bodies
        matrix["POST /api/v1/scans [other tenant configuration_id]"] = {"other_tenant_admin": client.post(
            f"{API}/scans", headers=other, json={"configuration_id": cfg["id"]}).status_code}
        matrix["POST /api/v1/scans/validate-credentials [other tenant stored config]"] = {
            "other_tenant_admin": client.post(f"{API}/scans/validate-credentials", headers=other, json={
                "configuration_id": cfg["id"], "provider_config_id": cfg["providers"][0]["id"]}).status_code}
    finally:
        d.dispatch_scan = original
    _check("auth_matrix", matrix)

    # Invariants (independent of the snapshot): no token -> 401; another tenant's object -> 404.
    for op, row in matrix.items():
        if "no_token" in row:
            assert row["no_token"] == 401 and row["invalid_token"] == 401, op
        if "other_tenant_admin" in row and not op.startswith("DELETE /api/v1/users"):
            assert row["other_tenant_admin"] == 404, (op, row)


# ===================================================== 3. OpenAPI schemas ==
def test_existing_openapi_schemas_are_preserved(app):
    spec = app.openapi()
    current = {"paths": normalize(spec["paths"]), "components": spec.get("components", {})}
    _check("openapi_schema", current)


# ================================================ 4. engine behaviour ==
ALGORITHMS = [("RSA", 1024, None), ("RSA", 2048, None), ("RSA", 3072, None), ("RSA", 4096, None),
              ("ECDSA", None, "P-256"), ("ECDSA", None, "P-384"), ("ECDH", None, "secp224r1"), ("Ed25519", None, None),
              ("X25519", None, None), ("DH", 1024, None), ("DH", 2048, None), ("DSA", 2048, None),
              ("AES-128-GCM", None, None), ("AES-256-GCM", None, None), ("AES-256-CBC", None, None),
              ("AES-128-ECB", None, None), ("3DES", None, None), ("DES", None, None), ("RC4", None, None),
              ("ChaCha20-Poly1305", None, None), ("SHA-1", None, None), ("SHA-256", None, None), ("MD5", None, None),
              ("SHA3-256", None, None), ("HMAC-SHA1", None, None), ("HMAC-SHA256", None, None),
              ("ML-KEM-768", None, None), ("ML-KEM-1024", None, None), ("ML-DSA-65", None, None),
              ("SLH-DSA-SHA2-128s", None, None), ("X25519MLKEM768", None, None), ("bcrypt", None, None),
              ("PBKDF2", None, None), ("sha256WithRSAEncryption", None, None), ("ecdsa-with-SHA384", None, None),
              ("Blowfish", None, None), ("totally-unknown-cipher", None, None)]
SUITES = ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
          "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-SHA384", "AES128-SHA", "DES-CBC3-SHA", "RC4-SHA",
          "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "NULL-MD5", "EXP-RC4-MD5",
          "ADH-AES128-SHA"]


def test_engine_behaviour_baseline():
    from app.engine.algorithms import identify, normalize_tls_version, parse_cipher_suite, tls_version_status
    algs = {}
    for raw, size, curve in ALGORITHMS:
        p = identify(raw, key_size=size, curve=curve)
        algs[f"{raw}|{size}|{curve}"] = {"name": p.name, "family": p.family, "primitive": p.primitive,
                                         "classical_status": p.classical_status.value, "quantum": p.quantum.value,
                                         "nist_quantum_level": p.nist_quantum_level,
                                         "classical_bits": p.classical_bits, "recognized": p.recognized}
    suites = {}
    for s in SUITES:
        i = parse_cipher_suite(s)
        suites[s] = {"key_exchange": i.key_exchange, "authentication": i.authentication, "cipher": i.cipher,
                     "mac": i.mac, "forward_secrecy": i.forward_secrecy, "flags": list(i.flags)}
    versions = {}
    for v in ("SSLv2", "SSLv3", "TLSv1", "TLS1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3", "TLS 1.3"):
        n = normalize_tls_version(v)
        versions[v] = {"normalized": n, "status": tls_version_status(n).value}
    _check("engine_behaviour", {"algorithms": algs, "cipher_suites": suites, "tls_versions": versions})
