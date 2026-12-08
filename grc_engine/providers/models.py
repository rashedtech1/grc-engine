"""Provider-neutral normalized resource models.

Providers translate native API responses into these models; checks consume ONLY
these models. Therefore a new provider never requires check changes, and a new
check works for every provider that emits the resource kinds it needs.

Conventions:
* ``None`` means "the provider could not tell us" — checks must report NO_DATA,
  never silently PASS.
* Every resource carries a :class:`ResourceRef` (provider, account, region, native
  ID and a pointer into the raw evidence it was derived from).
* Fields declared with :func:`sensitive_field` are redacted in reports according to
  ``config/redaction.yaml``.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, computed_field, field_validator

SENSITIVE = "sensitive"


def sensitive_field(**kwargs: Any) -> Any:
    """``Field`` marked as sensitive (personal data or identifiers subject to redaction)."""
    return Field(json_schema_extra={SENSITIVE: True}, **kwargs)


class ProviderKind(StrEnum):
    AZURE = "azure"
    AWS = "aws"
    GCP = "gcp"
    DIGITALOCEAN = "digitalocean"
    OCI = "oci"
    KUBERNETES = "kubernetes"
    WAZUH = "wazuh"
    GITHUB = "github"


class FrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ResourceRef(FrozenModel):
    """Where a resource lives and where its raw evidence is."""

    provider: ProviderKind
    account_id: Annotated[str, Field(min_length=1, max_length=256)]
    """AWS account ID, Azure subscription/tenant ID, GCP project/org, DO team, k8s cluster."""
    account_name: str | None = None
    region: str | None = None
    """Region/location; ``"global"`` for global services."""
    resource_id: Annotated[str, Field(min_length=1, max_length=2048)]
    """Provider-native identifier (ARN, Azure resource ID, GCP full resource name, ...)."""
    raw_ref: str | None = None
    """``<evidence_item_id>#<json-pointer>`` into the raw evidence, set by the evidence store."""


class NormalizedResource(FrozenModel):
    """Base class of every normalized resource."""

    kind: str
    """Discriminator, fixed per subclass (e.g. ``"identity_user"``)."""
    ref: ResourceRef
    name: str
    tags: dict[str, str] = {}
    collected_at: AwareDatetime


# ----------------------------------------------------------------------------- identity


MfaMethod = Literal["totp", "fido2", "push", "sms", "voice", "hardware", "email", "unknown"]


class MfaStatus(FrozenModel):
    enabled: bool | None
    """True if the user must/can complete MFA at sign-in; None if unknown."""
    enforced_by: (
        Literal["per_user", "conditional_access", "security_defaults", "org_policy", "idp", "none"]
        | None
    ) = None
    methods: list[MfaMethod] = []
    phishing_resistant: bool | None = None


class IdentityUser(NormalizedResource):
    kind: Literal["identity_user"] = "identity_user"
    principal_name: str = sensitive_field()
    user_type: Literal["human", "service", "root", "guest"]
    enabled: bool
    interactive_login: bool | None
    """Can sign in interactively (console/password)."""
    mfa: MfaStatus
    is_privileged: bool = False
    last_sign_in: AwareDatetime | None = None
    created_at: AwareDatetime | None = None


class CredentialKey(NormalizedResource):
    kind: Literal["credential_key"] = "credential_key"
    owner_principal: str = sensitive_field()
    key_type: Literal[
        "access_key", "service_account_key", "client_secret", "certificate", "api_token"
    ]
    active: bool
    created_at: AwareDatetime | None
    last_used_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None

    def age_days(self, now: datetime) -> int | None:
        """Age in whole days, or None if the creation time is unknown."""
        return None if self.created_at is None else (now - self.created_at).days


class PasswordPolicy(NormalizedResource):
    kind: Literal["password_policy"] = "password_policy"
    min_length: int | None
    max_age_days: int | None = None
    reuse_prevention: int | None = None
    lockout_threshold: int | None = None
    breached_password_check: bool | None = None


class PrivilegedRole(NormalizedResource):
    """One privileged role binding (principal x role x scope)."""

    kind: Literal["privileged_role"] = "privileged_role"
    role_name: str
    role_tier: Literal["owner", "admin", "security_admin", "user_access_admin", "editor"]
    scope: str
    principal_id: str = sensitive_field()
    principal_type: Literal["user", "group", "service", "unknown"]
    standing: bool = True
    """False when only eligible via just-in-time elevation (PIM / JIT)."""


# ----------------------------------------------------------------------------- data & crypto


class EncryptionConfig(FrozenModel):
    at_rest_enabled: bool | None
    key_management: (
        Literal["provider_managed", "customer_managed", "customer_supplied", "none"] | None
    ) = None
    kms_key_ref: str | None = None
    in_transit_enforced: bool | None = None
    min_tls_version: str | None = None


class StorageBucket(NormalizedResource):
    """S3 bucket, Azure storage account/container, GCS bucket, DO Space, OCI bucket."""

    kind: Literal["storage_bucket"] = "storage_bucket"
    public_access: Literal["blocked", "private", "public_read", "public_write", "unknown"]
    account_level_block: bool | None = None
    uniform_access: bool | None = None
    versioning: bool | None = None
    encryption: EncryptionConfig
    access_logging: bool | None = None


class KmsKey(NormalizedResource):
    kind: Literal["kms_key"] = "kms_key"
    key_manager: Literal["customer", "provider"]
    state: Literal["enabled", "disabled", "pending_deletion", "unknown"]
    rotation_enabled: bool | None
    rotation_period_days: int | None = None
    purge_protection: bool | None = None
    vault_public_network: bool | None = None


class DatabaseInstance(NormalizedResource):
    kind: Literal["database_instance"] = "database_instance"
    engine: str
    engine_version: str | None = None
    publicly_accessible: bool | None
    allowed_sources: list[str] = []
    encryption: EncryptionConfig
    backup_enabled: bool | None
    backup_retention_days: int | None = None
    geo_redundant_backup: bool | None = None


class ComputeInstance(NormalizedResource):
    kind: Literal["compute_instance"] = "compute_instance"
    state: str
    os_family: Literal["linux", "windows", "other"] | None = None
    public_ips: list[str] = []
    disk_encryption: EncryptionConfig
    security_agent: bool | None = None
    imds_v2_enforced: bool | None = None


# ----------------------------------------------------------------------------- network

_INTERNET = frozenset({"0.0.0.0/0", "::/0", "*", "internet", "any"})


class NetworkRule(NormalizedResource):
    """Security group / NSG / VPC firewall / DO firewall / k8s NetworkPolicy rule."""

    kind: Literal["network_rule"] = "network_rule"
    direction: Literal["ingress", "egress"]
    action: Literal["allow", "deny"]
    protocol: Literal["tcp", "udp", "icmp", "any"]
    port_ranges: list[tuple[int, int]]
    """Inclusive ranges; ``[(0, 65535)]`` means all ports."""
    sources: list[str]
    attached_to: list[str] = []
    priority: int | None = None

    @field_validator("port_ranges")
    @classmethod
    def _valid_ranges(cls, v: list[tuple[int, int]]) -> list[tuple[int, int]]:
        for lo, hi in v:
            if not (0 <= lo <= hi <= 65535):
                raise ValueError(f"invalid port range {lo}-{hi}")
        return v

    @computed_field  # type: ignore[prop-decorator]
    @property
    def internet_exposed(self) -> bool:
        """True for allow-ingress rules whose sources include the whole internet."""
        if self.direction != "ingress" or self.action != "allow":
            return False
        for src in self.sources:
            if src.lower() in _INTERNET:
                return True
            try:
                if ipaddress.ip_network(src, strict=False).prefixlen == 0:
                    return True
            except ValueError:
                continue
        return False

    def covers_port(self, port: int) -> bool:
        """True if ``port`` falls in any of this rule's ranges (protocol-agnostic)."""
        return any(lo <= port <= hi for lo, hi in self.port_ranges)


# ------------------------------------------------------------- logging & security services


class LogConfig(NormalizedResource):
    kind: Literal["log_config"] = "log_config"
    log_category: Literal[
        "control_plane_audit", "data_access", "sign_in", "network_flow", "workload"
    ]
    enabled: bool
    covers_all_regions: bool | None = None
    covers_scope: str
    retention_days: int | None = None
    """None = unknown; -1 = retained indefinitely."""
    integrity_protected: bool | None = None
    destination: str | None = None


class SecurityServiceStatus(NormalizedResource):
    """GuardDuty, Defender plans, Security Hub, SCC, AWS Config, Cloud Guard, ..."""

    kind: Literal["security_service"] = "security_service"
    service: Literal["threat_detection", "posture_management", "config_recording", "vuln_scanning"]
    product: str
    enabled: bool
    coverage: str | None = None


Severity = Literal["critical", "high", "medium", "low", "info"]


class SecurityFinding(NormalizedResource):
    kind: Literal["security_finding"] = "security_finding"
    source: str
    severity: Severity
    status: Literal["open", "resolved", "suppressed"]
    title: str
    cve_ids: list[str] = []
    compliance_tags: list[str] = []
    first_seen: AwareDatetime | None = None
    resource: str | None = None


# ----------------------------------------------------------------------------- collection envelope


class CollectionError(FrozenModel):
    """A non-fatal failure while collecting from one provider/account/operation."""

    provider: ProviderKind
    account_id: str | None
    operation: str
    error_type: Literal["auth", "permission", "throttled", "timeout", "api", "parse"]
    message: Annotated[str, Field(max_length=2000)]
    occurred_at: AwareDatetime


AnyResource = Annotated[
    IdentityUser
    | CredentialKey
    | PasswordPolicy
    | PrivilegedRole
    | StorageBucket
    | KmsKey
    | DatabaseInstance
    | ComputeInstance
    | NetworkRule
    | LogConfig
    | SecurityServiceStatus
    | SecurityFinding,
    Field(discriminator="kind"),
]
"""Discriminated union of every resource model (round-trips through JSON)."""

RESOURCE_TYPES: dict[str, type[NormalizedResource]] = {
    str(cls.model_fields["kind"].default): cls
    for cls in (
        IdentityUser,
        CredentialKey,
        PasswordPolicy,
        PrivilegedRole,
        StorageBucket,
        KmsKey,
        DatabaseInstance,
        ComputeInstance,
        NetworkRule,
        LogConfig,
        SecurityServiceStatus,
        SecurityFinding,
    )
}


class CollectionResult(FrozenModel):
    """Everything one provider returned for one account in one run."""

    provider: ProviderKind
    account_id: str
    collector_version: str
    started_at: AwareDatetime
    finished_at: AwareDatetime
    resources: list[AnyResource] = []
    errors: list[CollectionError] = []

    def of_kind[R: NormalizedResource](self, cls: type[R]) -> list[R]:
        """Resources of exactly type ``cls``."""
        return [r for r in self.resources if isinstance(r, cls) and type(r) is cls]


def sensitive_fields(cls: type[BaseModel]) -> frozenset[str]:
    """Names of fields on ``cls`` marked with :func:`sensitive_field`."""
    out = set()
    for name, info in cls.model_fields.items():
        extra = info.json_schema_extra
        if isinstance(extra, dict) and extra.get(SENSITIVE):
            out.add(name)
    return frozenset(out)
