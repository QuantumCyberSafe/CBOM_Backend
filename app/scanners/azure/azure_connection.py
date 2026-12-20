"""
Azure Log Analytics connection utilities.
"""
import logging
import os
from functools import lru_cache
from dotenv import load_dotenv
from azure.identity import (
    ClientSecretCredential,
    DefaultAzureCredential,
    ManagedIdentityCredential,
)
from azure.keyvault.secrets import SecretClient
from azure.monitor.query import LogsQueryClient
logger = logging.getLogger(__name__)

# Load variables from a local .env file (does not override real env vars)
load_dotenv()

# Supported values for AZURE_KEY_VAULT_AUTH_MODE
AUTH_MODE_MANAGED_IDENTITY = "managed_identity"
AUTH_MODE_SERVICE_PRINCIPAL = "service_principal"
AUTH_MODE_DEFAULT = "default"
_AUTH_MODES = (
    AUTH_MODE_MANAGED_IDENTITY,
    AUTH_MODE_SERVICE_PRINCIPAL,
    AUTH_MODE_DEFAULT,
)


def _require_env(name: str) -> str:
    value = (os.getenv(name) or "").strip()
    if not value:
        raise ValueError(f"{name} not found in environment variables")
    return value


class AzureConnection:
    """Azure Log Analytics connection manager.

    Authentication is selected with AZURE_KEY_VAULT_AUTH_MODE:
      * managed_identity  - (inside Azure) a Managed Identity reads the
        Service Principal secret from Key Vault; the Service Principal
        queries Log Analytics.
      * service_principal - (local/dev) the Service Principal secret is
        taken from AZURE_APPLICATION_INSIGHT_CLIENT_SECRET; Key Vault, if
        used, is accessed with the same Service Principal.
      * default           - DefaultAzureCredential (az login, VS Code,
        environment variables, managed identity ...).
    """
    def __init__(self):
        self._credential = None
        self._client = None
        self._secret_client = None
        self._client_secret = None
        self._connection_string = None

    @staticmethod
    def _auth_mode() -> str:
        mode = (
            os.getenv("AZURE_KEY_VAULT_AUTH_MODE")
            or AUTH_MODE_MANAGED_IDENTITY
        ).strip().lower()
        if mode not in _AUTH_MODES:
            raise ValueError(
                f"Invalid AZURE_KEY_VAULT_AUTH_MODE '{mode}'. "
                f"Expected one of: {', '.join(_AUTH_MODES)}"
            )
        return mode

    def _service_principal_from_env(self) -> ClientSecretCredential:
        """Service Principal credential using the secret from the environment."""
        return ClientSecretCredential(
            tenant_id=_require_env("AZURE_APPLICATION_INSIGHT_TENANT_ID"),
            client_id=_require_env("AZURE_APPLICATION_INSIGHT_CLIENT_ID"),
            client_secret=_require_env(
                "AZURE_APPLICATION_INSIGHT_CLIENT_SECRET"
            ),
        )

    def _key_vault_credential(self):
        """Credential used to access Key Vault, based on the auth mode."""
        mode = self._auth_mode()
        if mode == AUTH_MODE_MANAGED_IDENTITY:
            return ManagedIdentityCredential(
                client_id=_require_env("MANAGED_IDENTITY_CLIENT_ID")
            )
        if mode == AUTH_MODE_SERVICE_PRINCIPAL:
            return self._service_principal_from_env()
        return DefaultAzureCredential()

    def _get_secret_client(self) -> SecretClient:
        """Create Azure Key Vault Secret Client."""
        if self._secret_client is None:
            key_vault_url = _require_env("KEY_VAULT_URL")
            logger.info("Creating Azure Key Vault SecretClient")
            self._secret_client = SecretClient(
                vault_url=key_vault_url,
                credential=self._key_vault_credential(),
            )
        return self._secret_client

    def _get_secret(self, secret_name: str) -> str:
        """Read secret from Azure Key Vault."""
        try:
            return self._get_secret_client().get_secret(secret_name).value
        except Exception as ex:
            logger.exception(
                "Failed to retrieve secret from Azure Key Vault"
            )
            raise RuntimeError(
                "Unable to retrieve secret from Azure Key Vault"
            ) from ex

    def _create_credential(self):
        """Create the credential used to query Log Analytics."""
        mode = self._auth_mode()
        logger.info("Azure auth mode: %s", mode)
        if mode == AUTH_MODE_SERVICE_PRINCIPAL:
            return self._service_principal_from_env()
        if mode == AUTH_MODE_DEFAULT:
            return DefaultAzureCredential()
        # managed_identity: fetch the Service Principal secret from Key Vault
        tenant_id = _require_env("AZURE_APPLICATION_INSIGHT_TENANT_ID")
        client_id = _require_env("AZURE_APPLICATION_INSIGHT_CLIENT_ID")
        if self._client_secret is None:
            logger.info(
                "Reading Azure Service Principal secret from Key Vault"
            )
            self._client_secret = self._get_secret(
                "AZURE-APPLICATION-INSIGHT-CLIENT-SECRET"
            )
        logger.info("Creating Azure Service Principal credential")
        return ClientSecretCredential(
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=self._client_secret,
        )
    def get_client(self) -> LogsQueryClient:
        """Get Azure Logs Query client."""
        if self._client is None:
            logger.info("Creating Azure LogsQueryClient")
            self._credential = self._create_credential()
            self._client = LogsQueryClient(
                credential=self._credential
            )
        return self._client
    def get_workspace_id(self) -> str:
        """Return Log Analytics Workspace ID."""
        workspace_id = os.getenv(
            "AZURE_APPLICATION_INSIGHT_WORKSPACE_ID"
        )
        if not workspace_id:
            raise ValueError(
                "AZURE_APPLICATION_INSIGHT_WORKSPACE_ID not found in environment variables"
            )
        return workspace_id
    def get_resource_id(self) -> str:
        """Return Application Insights Resource ID."""
        resource_id = os.getenv(
            "AZURE_APPLICATION_INSIGHT_RESOURCE_ID"
        )
        if not resource_id:
            raise ValueError(
                "AZURE_APPLICATION_INSIGHT_RESOURCE_ID not found in environment variables"
            )
        return resource_id
    def get_connection_string(self) -> str:
        """Return Application Insights connection string."""
        if self._connection_string is None:
            logger.info(
                "Reading Application Insights connection string from Key Vault"
            )
            self._connection_string = self._get_secret(
                "AZURE-APPLICATION-INSIGHT-CONN-STRING"
            )
        return self._connection_string
@lru_cache()
def get_azure_connection() -> AzureConnection:
    """Return cached Azure connection instance."""
    return AzureConnection()
def get_logs_query_client() -> LogsQueryClient:
    """Return Azure LogsQueryClient."""
    return get_azure_connection().get_client()
def get_workspace_id() -> str:
    """Return configured Workspace ID."""
    return get_azure_connection().get_workspace_id()
def get_resource_id() -> str:
    """Return configured Application Insights Resource ID."""
    return get_azure_connection().get_resource_id()
def get_connection_string() -> str:
    """Return configured Application Insights connection string."""
    return get_azure_connection().get_connection_string()