from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import TypeAdapter, ValidationError

from grc_engine.providers.models import (
    RESOURCE_TYPES,
    AnyResource,
    CollectionResult,
    CredentialKey,
    EncryptionConfig,
    IdentityUser,
    MfaStatus,
    NetworkRule,
    ProviderKind,
    ResourceRef,
    StorageBucket,
    sensitive_fields,
)

NOW = datetime(2026, 12, 1, tzinfo=UTC)


def ref(provider: ProviderKind = ProviderKind.AWS, rid: str = "r1") -> ResourceRef:
    return ResourceRef(provider=provider, account_id="123", region="eu-west-1", resource_id=rid)


def rule(**kw: object) -> NetworkRule:
    base: dict[str, object] = {
        "ref": ref(),
        "name": "sg-1",
        "collected_at": NOW,
        "direction": "ingress",
        "action": "allow",
        "protocol": "tcp",
        "port_ranges": [(22, 22)],
        "sources": ["0.0.0.0/0"],
    }
    base.update(kw)
    return NetworkRule.model_validate(base)


@pytest.mark.parametrize(
    ("sources", "exposed"),
    [
        (["0.0.0.0/0"], True),
        (["::/0"], True),
        (["Internet"], True),
        (["*"], True),
        (["10.0.0.0/8"], False),
        (["203.0.113.4/32"], False),
        (["sg-12345"], False),
    ],
)
def test_internet_exposure(sources: list[str], exposed: bool) -> None:
    assert rule(sources=sources).internet_exposed is exposed


def test_egress_and_deny_are_not_exposure() -> None:
    assert not rule(direction="egress").internet_exposed
    assert not rule(action="deny").internet_exposed


def test_port_coverage_and_validation() -> None:
    r = rule(port_ranges=[(20, 25), (3389, 3389)])
    assert r.covers_port(22) and r.covers_port(3389) and not r.covers_port(80)
    with pytest.raises(ValidationError):
        rule(port_ranges=[(10, 5)])
    with pytest.raises(ValidationError):
        rule(port_ranges=[(0, 70000)])


def test_naive_datetimes_rejected() -> None:
    with pytest.raises(ValidationError):
        rule(collected_at=datetime(2026, 1, 1))  # noqa: DTZ001


def test_unknown_fields_rejected_and_models_frozen() -> None:
    with pytest.raises(ValidationError):
        rule(unexpected=1)
    r = rule()
    with pytest.raises(ValidationError):
        r.name = "x"  # type: ignore[misc]


def test_discriminated_union_roundtrip() -> None:
    user = IdentityUser(
        ref=ref(),
        name="alice",
        collected_at=NOW,
        principal_name="alice@example.com",
        user_type="human",
        enabled=True,
        interactive_login=True,
        mfa=MfaStatus(enabled=False),
    )
    bucket = StorageBucket(
        ref=ref(rid="b"),
        name="logs",
        collected_at=NOW,
        public_access="blocked",
        encryption=EncryptionConfig(at_rest_enabled=True, key_management="customer_managed"),
    )
    result = CollectionResult(
        provider=ProviderKind.AWS,
        account_id="123",
        collector_version="0.1.0",
        started_at=NOW,
        finished_at=NOW,
        resources=[user, bucket],
    )
    restored = CollectionResult.model_validate_json(result.model_dump_json())
    assert restored == result
    assert restored.of_kind(IdentityUser) == [user]
    assert restored.of_kind(StorageBucket) == [bucket]
    adapter: TypeAdapter[AnyResource] = TypeAdapter(AnyResource)
    assert isinstance(adapter.validate_python(bucket.model_dump()), StorageBucket)


def test_resource_type_registry_complete() -> None:
    assert set(RESOURCE_TYPES) == {
        "identity_user",
        "credential_key",
        "password_policy",
        "privileged_role",
        "storage_bucket",
        "kms_key",
        "database_instance",
        "compute_instance",
        "network_rule",
        "log_config",
        "security_service",
        "security_finding",
    }


def test_sensitive_fields_marked() -> None:
    assert sensitive_fields(IdentityUser) == {"principal_name"}
    assert sensitive_fields(CredentialKey) == {"owner_principal"}


def test_credential_key_age() -> None:
    key = CredentialKey(
        ref=ref(),
        name="AKIA…",
        collected_at=NOW,
        owner_principal="svc",
        key_type="access_key",
        active=True,
        created_at=NOW - timedelta(days=120),
    )
    assert key.age_days(NOW) == 120
    assert key.model_copy(update={"created_at": None}).age_days(NOW) is None
