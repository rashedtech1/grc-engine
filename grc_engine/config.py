"""Application configuration.

Sources, lowest to highest precedence:

1. defaults in this module
2. YAML file at ``$GRC_CONFIG`` (default ``config/grc-engine.yaml`` if present)
3. ``.env`` file (development only)
4. environment variables ``GRC_<SECTION>__<KEY>``
   (e.g. ``GRC_REMINDERS__FIRST_START_REMINDER_AFTER_DAYS``); the value ``null``
   unsets an optional field.

Any string value of a :data:`Secret` field may be a ``secret://`` reference (see
:mod:`grc_engine.secrets`). Plain secret values are only accepted from environment
variables; the YAML loader rejects literal values for secret fields so that config
files can never contain secrets.
"""

from __future__ import annotations

import os
from functools import lru_cache
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, SecretStr, model_validator
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

from grc_engine.secrets import is_secret_ref, resolve_secret_ref

DEFAULT_CONFIG_PATH = Path("config/grc-engine.yaml")
MAX_CONFIG_BYTES = 256 * 1024


def _resolve(value: Any) -> Any:
    if is_secret_ref(value):
        return SecretStr(resolve_secret_ref(value))
    return value


Secret = Annotated[SecretStr, BeforeValidator(_resolve)]
"""A secret value; accepts a ``secret://`` reference or (from env only) a literal."""


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AppConfig(_Section):
    environment: Literal["development", "test", "production"] = "production"
    base_url: str = Field("https://grc.example.com", pattern=r"^https?://[A-Za-z0-9.\-:\[\]]+/?$")
    instance_name: str = Field("grc-engine", max_length=80)


class DatabaseConfig(_Section):
    url: Secret | None = None
    migration_url: Secret | None = None
    """Owner-role URL used by Alembic. Falls back to ``url``."""
    app_role: str = Field("grc_app", pattern=r"^[a-z_][a-z0-9_]{0,62}$")
    pool_size: int = Field(10, ge=1, le=100)
    echo: bool = False


class RedisConfig(_Section):
    url: Secret | None = None


class EvidenceConfig(_Section):
    backend: Literal["local"] = "local"
    root: Path = Path("/var/lib/grc-engine/evidence")


class UploadConfig(_Section):
    root: Path = Path("/var/lib/grc-engine/uploads")
    max_file_mb: int = Field(25, ge=1, le=500)
    clamd_host: str = "clamav"
    clamd_port: int = Field(3310, ge=1, le=65535)


class Argon2Config(_Section):
    time_cost: int = Field(3, ge=2, le=20)
    memory_cost_kib: int = Field(65536, ge=19456, le=1048576)
    parallelism: int = Field(4, ge=1, le=16)


class PasswordPolicyConfig(_Section):
    min_length: int = Field(14, ge=12, le=128)
    max_length: int = Field(256, ge=64, le=1024)
    history_size: int = Field(5, ge=0, le=24)
    breached_list_path: Path | None = None


class LockoutConfig(_Section):
    max_failures: int = Field(5, ge=3, le=50)
    window_minutes: int = Field(15, ge=1, le=1440)
    lockout_minutes: int = Field(15, ge=1, le=1440)
    progressive_delay_base_ms: int = Field(250, ge=0, le=5000)
    progressive_delay_max_ms: int = Field(4000, ge=0, le=30000)
    alert_after_lockouts: int = Field(3, ge=1, le=100)
    """Repeated-lockout threshold (within 24 h) that triggers an admin alert."""


class AdminAuthConfig(_Section):
    session_idle_minutes: int = Field(15, ge=1, le=240)
    session_absolute_hours: int = Field(8, ge=1, le=24)
    reauth_max_age_minutes: int = Field(5, ge=1, le=60)
    password_reset_token_minutes: int = Field(15, ge=5, le=60)
    recovery_code_count: int = Field(10, ge=5, le=20)
    ip_allowlist: list[IPv4Network | IPv6Network] = []
    oidc_enabled: bool = False
    lockout: LockoutConfig = LockoutConfig()


class AssigneeAuthConfig(_Section):
    key_ttl_days: int = Field(90, ge=1, le=365)
    session_idle_minutes: int = Field(30, ge=1, le=240)
    session_absolute_hours: int = Field(8, ge=1, le=24)
    key_requests_per_email_per_hour: int = Field(3, ge=1, le=20)
    key_requests_per_ip_per_hour: int = Field(10, ge=1, le=200)
    key_request_response_floor_ms: int = Field(600, ge=0, le=5000)
    email_otp_minutes: int = Field(10, ge=2, le=30)
    email_otp_max_attempts: int = Field(5, ge=1, le=10)
    lockout: LockoutConfig = LockoutConfig()


class ReminderConfig(_Section):
    job_interval_minutes: int = Field(60, ge=5, le=1440)
    first_start_reminder_after_days: int = Field(3, ge=1, le=60)
    start_reminder_interval_hours: int = Field(24, ge=1, le=336)
    due_reminders_enabled: bool = True
    due_reminder_days_before: list[int] = [7, 1]
    escalation_enabled: bool = True
    escalate_after_reminders: int = Field(5, ge=1, le=50)


class CaptchaConfig(_Section):
    provider: Literal["altcha", "turnstile", "hcaptcha", "disabled"] = "altcha"
    hmac_key: Secret | None = None
    """ALTCHA challenge signing key."""
    altcha_max_number: int = Field(100_000, ge=1_000, le=10_000_000)
    altcha_expiry_seconds: int = Field(600, ge=60, le=3600)
    site_key: str | None = None
    secret_key: Secret | None = None


class MailConfig(_Section):
    host: str = "mailpit"
    port: int = Field(587, ge=1, le=65535)
    security: Literal["starttls", "tls", "none"] = "starttls"
    username: str | None = None
    password: Secret | None = None
    from_address: str = Field("grc@example.com", pattern=r"^[^@\s<>\"]+@[^@\s<>\"]+$")
    from_name: str = Field("GRC Engine", max_length=80, pattern=r"^[^\r\n<>\"]+$")


class SecurityKeysConfig(_Section):
    session_signing_key: Secret | None = None
    token_signing_key: Secret | None = None
    totp_encryption_key: Secret | None = None
    """Base64 (urlsafe) encoding of 32 random bytes, used for AES-256-GCM."""


class LoggingConfig(_Section):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    json_output: bool = True
    syslog_host: str | None = None
    syslog_port: int = Field(514, ge=1, le=65535)
    syslog_protocol: Literal["udp", "tcp"] = "udp"


class Settings(BaseSettings):
    """Root configuration object."""

    model_config = SettingsConfigDict(
        env_prefix="GRC_",
        env_nested_delimiter="__",
        env_file=".env",
        env_file_encoding="utf-8",
        env_parse_none_str="null",
        extra="forbid",
        frozen=True,
    )

    app: AppConfig = AppConfig()
    database: DatabaseConfig = DatabaseConfig()
    redis: RedisConfig = RedisConfig()
    evidence: EvidenceConfig = EvidenceConfig()
    uploads: UploadConfig = UploadConfig()
    argon2: Argon2Config = Argon2Config()
    password_policy: PasswordPolicyConfig = PasswordPolicyConfig()
    admin_auth: AdminAuthConfig = AdminAuthConfig()
    assignee_auth: AssigneeAuthConfig = AssigneeAuthConfig()
    reminders: ReminderConfig = ReminderConfig()
    captcha: CaptchaConfig = CaptchaConfig()
    mail: MailConfig = MailConfig()
    keys: SecurityKeysConfig = SecurityKeysConfig()
    logging: LoggingConfig = LoggingConfig()

    @model_validator(mode="after")
    def _production_guards(self) -> Settings:
        if self.app.environment == "production":
            if not self.app.base_url.startswith("https://"):
                raise ValueError("app.base_url must use https in production")
            if self.captcha.provider == "disabled":
                raise ValueError("captcha cannot be disabled in production")
            if self.mail.security == "none":
                raise ValueError("mail.security 'none' is not allowed in production")
        return self

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            env_settings,
            _KnownSectionsOnly(settings_cls, dotenv_settings),
            _YamlSource(settings_cls),
        )


# Field names (dotted) that hold secrets; literal values are refused in YAML.
_SECRET_PATHS = frozenset(
    {
        "database.url",
        "database.migration_url",
        "redis.url",
        "captcha.hmac_key",
        "captcha.secret_key",
        "mail.password",
        "keys.session_signing_key",
        "keys.token_signing_key",
        "keys.totp_encryption_key",
    }
)


class ConfigFileError(ValueError):
    """The YAML config file is invalid or contains a literal secret."""


def load_yaml_config(path: Path) -> dict[str, Any]:
    """Load and sanity-check the YAML config file (size-limited, ``safe_load``)."""
    if path.stat().st_size > MAX_CONFIG_BYTES:
        raise ConfigFileError(f"{path} exceeds {MAX_CONFIG_BYTES} bytes")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ConfigFileError(f"{path}: top level must be a mapping")
    for dotted in _SECRET_PATHS:
        section, key = dotted.split(".")
        value = (data.get(section) or {}).get(key)
        if value is not None and not is_secret_ref(value):
            raise ConfigFileError(
                f"{path}: {dotted} must be a secret:// reference, never a literal value"
            )
    return data


class _KnownSectionsOnly(PydanticBaseSettingsSource):
    """Wrap the ``.env`` source and drop keys that are not settings sections.

    The same ``.env`` also feeds Docker Compose (``GRC_DOMAIN``, database
    passwords, ...). Those variables share the ``GRC_`` prefix but are not
    settings, so they must not trip ``extra="forbid"``. Unknown keys *inside*
    a section are still rejected.
    """

    def __init__(self, settings_cls: type[BaseSettings], inner: PydanticBaseSettingsSource):
        super().__init__(settings_cls)
        self._inner = inner

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        return None, field_name, False  # pragma: no cover - unused, __call__ overrides

    def __call__(self) -> dict[str, Any]:
        known = self.settings_cls.model_fields
        return {k: v for k, v in self._inner().items() if k in known}


class _YamlSource(PydanticBaseSettingsSource):
    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        return None, field_name, False  # pragma: no cover - unused, __call__ overrides

    def __call__(self) -> dict[str, Any]:
        explicit = os.environ.get("GRC_CONFIG")
        path = Path(explicit) if explicit else DEFAULT_CONFIG_PATH
        if not path.is_file():
            if explicit:
                raise ConfigFileError(f"GRC_CONFIG points to missing file {path}")
            return {}
        return load_yaml_config(path)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings (cached)."""
    return Settings()
