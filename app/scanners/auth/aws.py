"""AWS authentication: access keys (incl. STS temporary credentials), named profile, default credential chain
(EC2 instance profile / ECS task role / EKS IRSA web identity / SSO) and STS AssumeRole (optionally with an
external id). Credentials obtained via AssumeRole are short-lived STS credentials (1 hour)."""
from __future__ import annotations

from typing import Any

# Minimum read-only IAM actions per component / threat source (all are covered by the AWS managed policy
# ``SecurityAudit``; nothing here can modify resources or return key material).
AWS_READ_ONLY_PERMISSIONS: dict[str, list[str]] = {
    "identity": ["sts:GetCallerIdentity"],
    "kms": ["kms:ListKeys", "kms:DescribeKey", "kms:GetKeyRotationStatus"],
    "acm": ["acm:ListCertificates", "acm:DescribeCertificate"],
    "elbv2": ["elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeListeners",
              "elasticloadbalancing:DescribeSSLPolicies"],
    "cloudfront": ["cloudfront:ListDistributions"],
    "iam_server_certificates": ["iam:ListServerCertificates", "iam:GetServerCertificate"],
    "guardduty": ["guardduty:ListDetectors", "guardduty:ListFindings", "guardduty:GetFindings"],
    "securityhub": ["securityhub:GetFindings"],
    "cloudtrail": ["cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus", "cloudtrail:LookupEvents"],
    "kms_audit": ["cloudtrail:LookupEvents"],
}


class AwsSessionProvider:
    """Builds (and caches) one boto3 session for the configured auth method."""

    def __init__(self, auth_method: str, credentials: dict[str, Any], settings: dict[str, Any]):
        self.auth_method, self.creds, self.settings = auth_method, credentials, settings
        self._session = None

    def _boto3(self):
        try:
            import boto3
        except ImportError as exc:
            from app.scanners.base import CollectorUnavailable
            raise CollectorUnavailable("boto3 is not installed") from exc
        return boto3

    def base_session(self):
        boto3 = self._boto3()
        if self.auth_method == "access_keys":
            # long-lived keys, or STS temporary credentials when a session token is supplied
            return boto3.Session(aws_access_key_id=self.creds["access_key_id"],
                                 aws_secret_access_key=self.creds["secret_access_key"],
                                 aws_session_token=self.creds.get("session_token"))
        if self.auth_method == "profile":
            return boto3.Session(profile_name=self.settings.get("profile_name"))
        return boto3.Session()   # default chain: env, instance profile, task role, IRSA web identity, SSO

    def session(self):
        if self._session is not None:
            return self._session
        base = self.base_session()
        role = self.settings.get("role_arn")
        if role:
            boto3 = self._boto3()
            kwargs = {"RoleArn": role, "RoleSessionName": self.settings.get("role_session_name") or "qsafe-cbom",
                      "DurationSeconds": 3600}
            if self.creds.get("external_id"):
                kwargs["ExternalId"] = self.creds["external_id"]
            c = base.client("sts").assume_role(**kwargs)["Credentials"]
            self._session = boto3.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                          aws_session_token=c["SessionToken"])
        else:
            self._session = base
        return self._session

    def client(self, service: str, region: str | None = None):
        from botocore.config import Config
        cfg = Config(retries={"max_attempts": 5, "mode": "adaptive"}, user_agent_extra="qsafe-cbom-readonly")
        return self.session().client(service, region_name=region, config=cfg)
