"""Azure authentication: service principal (client secret), managed identity, Azure CLI (local development) and
DefaultAzureCredential (environment / workload identity / managed identity; interactive browser excluded)."""
from __future__ import annotations

from typing import Any

# Built-in read-only roles that cover every component and telemetry source.
AZURE_READ_ONLY_ROLES: dict[str, list[str]] = {
    "control_plane": ["Reader"],
    "key_vault_data_plane": ["Key Vault Reader", "Key Vault Certificate User (public certificate only)"],
    "defender": ["Security Reader"],
    "activity_log": ["Reader (Microsoft.Insights/eventtypes/values/read)"],
    "log_analytics": ["Log Analytics Reader (workspace holding SigninLogs / AuditLogs / Key Vault diagnostics)"],
}


def build_azure_credential(auth_method: str, creds: dict[str, Any]):
    try:
        from azure import identity
    except ImportError as exc:
        from app.scanners.base import CollectorUnavailable
        raise CollectorUnavailable("azure-identity is not installed") from exc
    if auth_method == "service_principal":
        return identity.ClientSecretCredential(tenant_id=creds["tenant_id"], client_id=creds["client_id"],
                                               client_secret=creds["client_secret"])
    if auth_method == "azure_cli":
        return identity.AzureCliCredential()
    if auth_method == "managed_identity":
        return identity.ManagedIdentityCredential(client_id=creds.get("client_id"))
    return identity.DefaultAzureCredential(exclude_interactive_browser_credential=True)
