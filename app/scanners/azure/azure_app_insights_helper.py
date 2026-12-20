
import os
from datetime import timedelta
from pathlib import Path

import pandas as pd
from dotenv import load_dotenv
from azure.identity import (
    ClientSecretCredential,
    DefaultAzureCredential,
)
from azure.monitor.query import LogsQueryClient
from azure.monitor.query import LogsQueryStatus

load_dotenv(Path(__file__).resolve().parent / ".env", override=True)


class AzureAppInsightsHelper:
    """Execute KQL queries against an Azure Log Analytics workspace."""

    def __init__(self):
        self.workspace_id = (
            os.getenv("LOG_ANALYTICS_WORKSPACE_ID")
            or os.getenv("AZURE_LOG_ANALYTICS_WORKSPACE_ID")
            or os.getenv("APPLICATIONINSIGHTS_WORKSPACE_ID")
        )

        if not self.workspace_id:
            raise ValueError(
                "Missing LOG_ANALYTICS_WORKSPACE_ID in .env"
            )

        tenant_id = os.getenv("AZURE_TENANT_ID")
        client_id = os.getenv("AZURE_CLIENT_ID")
        client_secret = os.getenv("AZURE_CLIENT_SECRET")

        if tenant_id and client_id and client_secret:
            self.credential = ClientSecretCredential(
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret=client_secret,
            )
        else:
            self.credential = DefaultAzureCredential()

        self.client = LogsQueryClient(self.credential)

    def execute_query(self, kql: str, days: int = 1) -> pd.DataFrame:
        """Execute KQL and return the results as a pandas DataFrame."""

        if days < 1:
            raise ValueError("days must be at least 1")

        response = self.client.query_workspace(
            workspace_id=self.workspace_id,
            query=kql,
            timespan=timedelta(days=days),
        )

        if response.status == LogsQueryStatus.PARTIAL:
            result = response.partial_data
        else:
            result = response

        if not result.tables:
            return pd.DataFrame()

        table = result.tables[0]

        return pd.DataFrame(
            data=table.rows,
            columns=[column.name for column in table.columns],
        )

    def close(self):
        self.client.close()
        self.credential.close()
