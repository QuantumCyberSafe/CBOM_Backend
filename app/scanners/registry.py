"""Provider -> collector class registry (single place the orchestrator and API use)."""
from __future__ import annotations

from app.scanners.application.collector import ApplicationCollector
from app.scanners.aws.collector import AwsCollector
from app.scanners.azure.collector import AzureCollector
from app.scanners.base import BaseCollector
from app.scanners.database.collector import DatabaseCollector
from app.scanners.gcp.collector import GcpCollector
from app.scanners.host.collector import HostCollector
from app.scanners.kubernetes.collector import KubernetesCollector
from app.scanners.network.collector import NetworkCollector
from app.scanners.snowflake.collector import SnowflakeCollector
from app.schemas.enums import Provider

COLLECTORS: dict[Provider, type[BaseCollector]] = {
    Provider.AZURE: AzureCollector, Provider.AWS: AwsCollector, Provider.GCP: GcpCollector,
    Provider.SNOWFLAKE: SnowflakeCollector, Provider.NETWORK: NetworkCollector, Provider.HOST: HostCollector,
    Provider.APPLICATION: ApplicationCollector, Provider.KUBERNETES: KubernetesCollector,
    Provider.DATABASE: DatabaseCollector,
}


def get_collector_class(provider: str | Provider) -> type[BaseCollector]:
    return COLLECTORS[Provider(provider)]
