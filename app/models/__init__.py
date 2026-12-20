"""Import every model so Base.metadata is complete (Alembic autogenerate, create_all)."""
from app.models.asset import CryptoAsset
from app.models.configuration import CredentialReference, ProviderConfiguration, ScanConfiguration
from app.models.evidence import EvidenceRecord
from app.models.feedback import ContactEnquiry, CustomerFeedback
from app.models.finding import Finding
from app.models.license import License
from app.models.migration import MigrationPlan, MigrationPlanItem
from app.models.policy import SecurityPolicy, SecurityPolicyVersion
from app.models.recommendation import AIRecommendation
from app.models.report import CbomRecord, ReportRecord
from app.models.scan import CollectionError, DiscoveredResource, ProviderRun, ScanJob, ScanStatusHistory
from app.models.threat import SecurityEventRecord, ThreatDetectionRecord
from app.models.user import AuditLog, Tenant, User

__all__ = [
    "AIRecommendation", "AuditLog", "CbomRecord", "ContactEnquiry", "CollectionError", "CredentialReference", "CryptoAsset", "CustomerFeedback",
    "DiscoveredResource", "EvidenceRecord", "Finding", "License", "MigrationPlan", "MigrationPlanItem", "ProviderConfiguration", "ProviderRun", "ReportRecord",
    "ScanConfiguration", "ScanJob", "ScanStatusHistory", "SecurityEventRecord", "SecurityPolicy", "SecurityPolicyVersion",
    "Tenant", "ThreatDetectionRecord", "User",
]
