"""Secret resolution.

Secrets are NEVER stored in code or config files. Config values may instead hold a
*secret reference* that is resolved at load time:

    secret://env/GRC_DATABASE_URL            environment variable (or .env in dev)
    secret://azure-keyvault/<vault>/<name>   Azure Key Vault (DefaultAzureCredential)
    secret://aws-sm/<region>/<secret-id>     AWS Secrets Manager (default credential chain)

Resolved values are wrapped in :class:`pydantic.SecretStr` by the config layer so
they are never printed or logged by accident.
"""

from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from functools import cache
from typing import ClassVar

# URI scheme, not a secret
SECRET_REF_PREFIX = "secret://"  # noqa: S105  # nosec B105
_REF_RE = re.compile(r"^secret://(?P<scheme>[a-z0-9-]+)/(?P<path>[A-Za-z0-9_./-]{1,256})$")


class SecretResolutionError(RuntimeError):
    """A secret reference could not be resolved. The message never contains the value."""


class SecretProvider(ABC):
    """Backend capable of resolving one ``secret://<scheme>/...`` reference scheme."""

    scheme: ClassVar[str]

    @abstractmethod
    def get(self, path: str) -> str:
        """Return the secret value for ``path`` or raise :class:`SecretResolutionError`."""


class EnvSecretProvider(SecretProvider):
    """Reads environment variables (``.env`` is loaded by pydantic-settings in dev)."""

    scheme = "env"

    def get(self, path: str) -> str:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", path):
            raise SecretResolutionError(
                f"invalid environment variable name in secret ref: {path!r}"
            )
        value = os.environ.get(path)
        if value is None or value == "":
            raise SecretResolutionError(f"environment variable {path} is not set")
        return value


class AzureKeyVaultSecretProvider(SecretProvider):
    """``secret://azure-keyvault/<vault-name>/<secret-name>`` via DefaultAzureCredential."""

    scheme = "azure-keyvault"

    def get(self, path: str) -> str:
        vault, _, name = path.partition("/")
        if not vault or not name or "/" in name:
            raise SecretResolutionError("azure-keyvault ref must be <vault>/<name>")
        try:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.secrets import SecretClient
        except ImportError as exc:  # pragma: no cover - optional extra
            raise SecretResolutionError("install grc-engine[azure-secrets]") from exc
        client = SecretClient(
            vault_url=f"https://{vault}.vault.azure.net", credential=DefaultAzureCredential()
        )
        value = client.get_secret(name).value
        if not value:
            raise SecretResolutionError(f"Key Vault secret {name} is empty")
        return str(value)


class AwsSecretsManagerProvider(SecretProvider):
    """``secret://aws-sm/<region>/<secret-id>`` via the default AWS credential chain."""

    scheme = "aws-sm"

    def get(self, path: str) -> str:
        region, _, secret_id = path.partition("/")
        if not region or not secret_id:
            raise SecretResolutionError("aws-sm ref must be <region>/<secret-id>")
        try:
            import boto3
        except ImportError as exc:  # pragma: no cover - optional extra
            raise SecretResolutionError("install grc-engine[aws-secrets]") from exc
        resp = boto3.client("secretsmanager", region_name=region).get_secret_value(
            SecretId=secret_id
        )
        value = resp.get("SecretString")
        if not value:
            raise SecretResolutionError(f"Secrets Manager secret {secret_id} has no SecretString")
        return str(value)


_PROVIDERS: dict[str, SecretProvider] = {
    p.scheme: p
    for p in (EnvSecretProvider(), AzureKeyVaultSecretProvider(), AwsSecretsManagerProvider())
}


def register_secret_provider(provider: SecretProvider) -> None:
    """Register an additional secret backend (e.g. HashiCorp Vault)."""
    _PROVIDERS[provider.scheme] = provider


def is_secret_ref(value: object) -> bool:
    """Return True if ``value`` is a ``secret://`` reference string."""
    return isinstance(value, str) and value.startswith(SECRET_REF_PREFIX)


@cache
def resolve_secret_ref(ref: str) -> str:
    """Resolve a ``secret://`` reference. Results are cached for the process lifetime."""
    match = _REF_RE.match(ref)
    if not match:
        raise SecretResolutionError("malformed secret reference")
    scheme, path = match["scheme"], match["path"]
    provider = _PROVIDERS.get(scheme)
    if provider is None:
        raise SecretResolutionError(f"unknown secret scheme {scheme!r}")
    return provider.get(path)
