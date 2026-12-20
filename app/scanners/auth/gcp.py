"""GCP authentication: service-account key JSON, Application Default Credentials and Workload Identity
(GKE metadata server via ADC, or a Workload Identity Federation ``external_account`` configuration — a credential
configuration file that contains no private key)."""
from __future__ import annotations

import json
from typing import Any

GCP_READ_ONLY_SCOPES = ["https://www.googleapis.com/auth/cloud-platform.read-only"]

GCP_READ_ONLY_ROLES: dict[str, list[str]] = {
    "kms": ["roles/cloudkms.viewer"],
    "scc": ["roles/securitycenter.findingsViewer"],
    "cloud_audit_logs": ["roles/logging.viewer"],
    "kms_audit": ["roles/logging.viewer (Admin Activity); roles/logging.privateLogViewer for Data Access logs"],
}


def build_gcp_credentials(auth_method: str, creds: dict[str, Any], scopes: list[str] | None = None):
    """Return google-auth credentials, or ``None`` to let client libraries use Application Default Credentials."""
    if auth_method == "service_account":
        from google.oauth2 import service_account
        info = json.loads(creds["service_account_json"])
        return service_account.Credentials.from_service_account_info(info, scopes=scopes or GCP_READ_ONLY_SCOPES)
    if auth_method == "workload_identity" and creds.get("external_account_json"):
        import google.auth
        info = json.loads(creds["external_account_json"])
        if info.get("type") != "external_account":
            raise ValueError("external_account_json must be a Workload Identity Federation configuration")
        credentials, _ = google.auth.load_credentials_from_dict(info, scopes=scopes or GCP_READ_ONLY_SCOPES)
        return credentials
    return None   # application_default / workload_identity on GKE: ADC (metadata server)
