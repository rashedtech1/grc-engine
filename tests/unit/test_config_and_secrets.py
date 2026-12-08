from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from grc_engine.config import ConfigFileError, Settings, load_yaml_config
from grc_engine.secrets import SecretResolutionError, is_secret_ref, resolve_secret_ref


@pytest.fixture(autouse=True)
def _clear_cache() -> None:
    resolve_secret_ref.cache_clear()


def test_defaults_are_secure() -> None:
    s = Settings()
    assert s.password_policy.min_length >= 14
    assert s.admin_auth.session_idle_minutes == 15
    assert s.assignee_auth.key_ttl_days == 90
    assert s.reminders.first_start_reminder_after_days == 3
    assert s.reminders.start_reminder_interval_hours == 24
    assert s.captcha.provider == "altcha"


def test_env_secret_ref_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MY_DB_URL", "postgresql://u:p@h/db")
    monkeypatch.setenv("GRC_DATABASE__URL", "secret://env/MY_DB_URL")
    s = Settings()
    assert s.database.url is not None
    assert s.database.url.get_secret_value() == "postgresql://u:p@h/db"
    assert "p@h" not in repr(s.database)


def test_missing_env_secret_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRC_DATABASE__URL", "secret://env/DOES_NOT_EXIST")
    with pytest.raises(SecretResolutionError):
        Settings()


@pytest.mark.parametrize(
    "ref",
    [
        "secret://env/lower",
        "secret://env/",
        "secret://nope/X",
        "secret:/env/X",
        "secret://env/A/../B",
    ],
)
def test_malformed_or_unknown_refs(ref: str) -> None:
    with pytest.raises(SecretResolutionError):
        resolve_secret_ref(ref)


def test_is_secret_ref() -> None:
    assert is_secret_ref("secret://env/X")
    assert not is_secret_ref("postgres://x")
    assert not is_secret_ref(None)


def test_yaml_rejects_literal_secrets(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("mail:\n  password: hunter2hunter2\n")
    with pytest.raises(ConfigFileError, match="secret://"):
        load_yaml_config(cfg)


def test_yaml_size_limit(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("# " + "x" * 300_000)
    with pytest.raises(ConfigFileError, match="exceeds"):
        load_yaml_config(cfg)


def test_yaml_loaded_via_grc_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("reminders:\n  first_start_reminder_after_days: 5\n")
    monkeypatch.setenv("GRC_CONFIG", str(cfg))
    monkeypatch.setenv("GRC_REMINDERS__START_REMINDER_INTERVAL_HOURS", "12")
    s = Settings()
    assert s.reminders.first_start_reminder_after_days == 5
    assert s.reminders.start_reminder_interval_hours == 12  # env beats YAML


def test_missing_explicit_config_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRC_CONFIG", "/nonexistent/grc.yaml")
    with pytest.raises(ConfigFileError):
        Settings()


def test_unknown_keys_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("reminders:\n  typo_key: 1\n")
    monkeypatch.setenv("GRC_CONFIG", str(cfg))
    with pytest.raises(ValidationError):
        Settings()


@pytest.mark.parametrize(
    ("env", "value"),
    [
        ("GRC_CAPTCHA__PROVIDER", "disabled"),
        ("GRC_APP__BASE_URL", "http://grc.example.com"),
        ("GRC_MAIL__SECURITY", "none"),
    ],
)
def test_production_guards(monkeypatch: pytest.MonkeyPatch, env: str, value: str) -> None:
    monkeypatch.setenv("GRC_APP__ENVIRONMENT", "production")
    monkeypatch.setenv(env, value)
    with pytest.raises(ValidationError):
        Settings()


def test_lockout_bounds_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRC_PASSWORD_POLICY__MIN_LENGTH", "8")
    with pytest.raises(ValidationError):
        Settings()


def test_mail_from_name_header_injection_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRC_MAIL__FROM_NAME", "GRC\r\nBcc: evil@example.com")
    with pytest.raises(ValidationError):
        Settings()


EXAMPLE = Path(__file__).resolve().parents[2] / "config" / "grc-engine.example.yaml"
EXAMPLE_ENV = {
    "GRC_DB_APP_URL": "postgresql+psycopg://grc_app:pw@postgres/grc",
    "GRC_REDIS_URL": "redis://:pw@redis:6379/0",
    "GRC_ALTCHA_HMAC_KEY": "k1",
    "GRC_SMTP_PASSWORD": "smtp",
    "GRC_SESSION_SIGNING_KEY": "k2",
    "GRC_TOKEN_SIGNING_KEY": "k3",
    "GRC_TOTP_ENCRYPTION_KEY": "k4",
}


def test_example_config_is_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    """The shipped example must load with only the documented env vars set."""
    for k, v in EXAMPLE_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("GRC_CONFIG", str(EXAMPLE))
    monkeypatch.delenv("GRC_APP__ENVIRONMENT")  # use the file's value -> production guards apply
    s = Settings()
    assert s.app.environment == "production"
    assert s.database.url is not None and s.database.migration_url is None
    assert s.mail.password is not None


def test_null_unsets_optional_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    for k, v in EXAMPLE_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("GRC_CONFIG", str(EXAMPLE))
    monkeypatch.setenv("GRC_MAIL__PASSWORD", "null")
    monkeypatch.setenv("GRC_DATABASE__MIGRATION_URL", "secret://env/GRC_DB_APP_URL")
    s = Settings()
    assert s.mail.password is None
    assert s.database.migration_url is not None


def test_dotenv_ignores_compose_only_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The Docker Compose .env shares the GRC_ prefix (GRC_DOMAIN, DB passwords).
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GRC_APP__ENVIRONMENT", raising=False)
    (tmp_path / ".env").write_text(
        "GRC_DOMAIN=localhost\nGRC_DB_APP_PASSWORD=x\nGRC_APP__ENVIRONMENT=development\n"
    )
    assert Settings().app.environment == "development"


def test_dotenv_still_rejects_unknown_key_in_section(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("GRC_APP__BOGUS=1\n")
    with pytest.raises(ValidationError):
        Settings()
