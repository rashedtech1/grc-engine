"""Cloud secret backends, exercised with stub SDK modules (no network)."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from grc_engine.secrets import (
    AwsSecretsManagerProvider,
    AzureKeyVaultSecretProvider,
    SecretProvider,
    SecretResolutionError,
    register_secret_provider,
    resolve_secret_ref,
)


@pytest.fixture(autouse=True)
def _clear() -> None:
    resolve_secret_ref.cache_clear()


@pytest.fixture
def fake_azure(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    calls: dict[str, Any] = {}

    class Cred:
        pass

    class Client:
        def __init__(self, vault_url: str, credential: object) -> None:
            calls["vault_url"] = vault_url

        def get_secret(self, name: str) -> Any:
            calls["name"] = name
            return types.SimpleNamespace(value="" if name == "empty" else "kv-value")

    identity = types.ModuleType("azure.identity")
    identity.DefaultAzureCredential = Cred  # type: ignore[attr-defined]
    kv = types.ModuleType("azure.keyvault.secrets")
    kv.SecretClient = Client  # type: ignore[attr-defined]
    for name, mod in {
        "azure": types.ModuleType("azure"),
        "azure.identity": identity,
        "azure.keyvault": types.ModuleType("azure.keyvault"),
        "azure.keyvault.secrets": kv,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)
    return calls


def test_azure_key_vault(fake_azure: dict[str, Any]) -> None:
    assert resolve_secret_ref("secret://azure-keyvault/myvault/db-url") == "kv-value"
    assert fake_azure == {"vault_url": "https://myvault.vault.azure.net", "name": "db-url"}


@pytest.mark.parametrize("path", ["myvault", "myvault/a/b", "/x"])
def test_azure_ref_shape(fake_azure: dict[str, Any], path: str) -> None:
    with pytest.raises(SecretResolutionError):
        AzureKeyVaultSecretProvider().get(path)


def test_azure_empty_secret(fake_azure: dict[str, Any]) -> None:
    with pytest.raises(SecretResolutionError, match="empty"):
        AzureKeyVaultSecretProvider().get("v/empty")


@pytest.fixture
def fake_boto3(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    calls: dict[str, Any] = {}

    class SM:
        def get_secret_value(self, SecretId: str) -> dict[str, str]:  # noqa: N803
            calls["id"] = SecretId
            return {} if SecretId == "binary" else {"SecretString": "sm-value"}

    boto3 = types.ModuleType("boto3")

    def client(service: str, region_name: str) -> SM:
        calls["service"], calls["region"] = service, region_name
        return SM()

    boto3.client = client  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "boto3", boto3)
    return calls


def test_aws_secrets_manager(fake_boto3: dict[str, Any]) -> None:
    assert resolve_secret_ref("secret://aws-sm/eu-west-1/prod/grc/db") == "sm-value"
    assert fake_boto3 == {"service": "secretsmanager", "region": "eu-west-1", "id": "prod/grc/db"}


def test_aws_errors(fake_boto3: dict[str, Any]) -> None:
    with pytest.raises(SecretResolutionError, match="region"):
        AwsSecretsManagerProvider().get("eu-west-1")
    with pytest.raises(SecretResolutionError, match="SecretString"):
        AwsSecretsManagerProvider().get("eu-west-1/binary")


def test_register_custom_provider() -> None:
    class Vault(SecretProvider):
        scheme = "vault"

        def get(self, path: str) -> str:
            return f"v:{path}"

    register_secret_provider(Vault())
    assert resolve_secret_ref("secret://vault/kv/grc") == "v:kv/grc"
