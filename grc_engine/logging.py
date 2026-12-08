"""Structured JSON logging with secret scrubbing.

Every log event passes through :func:`scrub_sensitive`, which replaces values of keys
that look like secrets (password, token, key, cookie, authorization, ...) with
``"[REDACTED]"`` at any nesting depth. Callers must still avoid logging secrets; this
is a safety net, not a licence.
"""

from __future__ import annotations

import logging
import logging.handlers
import re
import sys
from collections.abc import Mapping, MutableMapping
from typing import Any

import structlog

from grc_engine.config import LoggingConfig

REDACTED = "[REDACTED]"
_SENSITIVE_KEY = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"authorization|cookie|session[_-]?id|otp|totp|recovery[_-]?code|credential|dsn)",
    re.IGNORECASE,
)
_MAX_DEPTH = 8


def _scrub(value: Any, depth: int = 0) -> Any:
    if depth > _MAX_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        return {
            k: (
                REDACTED
                if isinstance(k, str) and _SENSITIVE_KEY.search(k)
                else _scrub(v, depth + 1)
            )
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [_scrub(v, depth + 1) for v in value]
    return value


def scrub_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of ``data`` with sensitive-looking keys redacted (recursively)."""
    scrubbed = _scrub(data)
    return scrubbed if isinstance(scrubbed, dict) else {}


def scrub_sensitive(
    _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """structlog processor that redacts sensitive keys recursively."""
    return scrub_mapping(event_dict)


def configure_logging(cfg: LoggingConfig) -> None:
    """Configure stdlib logging + structlog. Optionally mirror to syslog (e.g. Wazuh)."""
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if cfg.syslog_host:
        import socket

        socktype = socket.SOCK_STREAM if cfg.syslog_protocol == "tcp" else socket.SOCK_DGRAM
        handlers.append(
            logging.handlers.SysLogHandler(
                address=(cfg.syslog_host, cfg.syslog_port), socktype=socktype
            )
        )
    logging.basicConfig(level=cfg.level, format="%(message)s", handlers=handlers, force=True)

    renderer: structlog.typing.Processor = (
        structlog.processors.JSONRenderer()
        if cfg.json_output
        else structlog.dev.ConsoleRenderer(colors=False)
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.format_exc_info,
            scrub_sensitive,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.getLevelName(cfg.level)),
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """Return a bound structlog logger."""
    logger: structlog.stdlib.BoundLogger = structlog.get_logger(name)
    return logger
