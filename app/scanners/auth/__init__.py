"""Reusable, read-only cloud authentication providers shared by crypto-discovery and threat-telemetry collectors.

Each provider builds SDK credentials from a configured ``auth_method`` without ever requesting key material or
write permissions. The documented minimum read-only permissions live next to each builder
(``AWS_READ_ONLY_PERMISSIONS`` etc.) and are surfaced in credential-validation results.
"""
from app.scanners.auth.aws import AWS_READ_ONLY_PERMISSIONS, AwsSessionProvider
from app.scanners.auth.azure import AZURE_READ_ONLY_ROLES, build_azure_credential
from app.scanners.auth.gcp import GCP_READ_ONLY_ROLES, GCP_READ_ONLY_SCOPES, build_gcp_credentials

__all__ = ["AWS_READ_ONLY_PERMISSIONS", "AZURE_READ_ONLY_ROLES", "AwsSessionProvider", "GCP_READ_ONLY_ROLES",
           "GCP_READ_ONLY_SCOPES", "build_azure_credential", "build_gcp_credentials"]
